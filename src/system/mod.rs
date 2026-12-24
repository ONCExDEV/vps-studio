//! Reading (and, on request, changing) the state of the remote machine.
//!
//! Every script is POSIX `sh`, sent on stdin to `sh -s`. That works the same
//! whatever the user's login shell is (bash, zsh, fish, ash) and keeps the
//! scripts out of the process list. One script returns several named blocks,
//! so a panel costs one round trip.
//!
//! Commands that need root run through [`Privilege`]: as root directly, with
//! `sudo -n`/`doas -n` when that works without a password, or with `sudo -S`
//! and the password the user entered for this session.

pub mod firewall;
pub mod logs;
pub mod overview;
pub mod ports;
pub mod processes;
pub mod profile;
pub mod security;
pub mod services;

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::ssh::{ExecOutput, SshConnection};

pub const MARKER: &str = "@@S:";

/// Something that can run a command; the SSH connection, or a fake in tests.
#[async_trait]
pub trait Remote: Send + Sync {
    async fn exec(&self, command: &str, stdin: Option<&[u8]>, timeout: Duration) -> AppResult<ExecOutput>;
}

#[async_trait]
impl Remote for SshConnection {
    async fn exec(&self, command: &str, stdin: Option<&[u8]>, timeout: Duration) -> AppResult<ExecOutput> {
        SshConnection::exec(self, command, stdin, timeout).await
    }
}

/// `echo` a block header followed by a command.
pub fn section(name: &str, command: &str) -> String {
    format!("echo '{MARKER}{name}'\n{command}\n")
}

/// Splits script output into its named blocks.
pub fn blocks(output: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let mut name: Option<String> = None;
    let mut body = String::new();
    for line in output.split('\n') {
        if let Some(next) = line.strip_prefix(MARKER) {
            if let Some(done) = name.take() {
                result.insert(done, body.trim_end().to_owned());
            }
            name = Some(next.trim().to_owned());
            body.clear();
        } else if name.is_some() {
            body.push_str(line.trim_end_matches('\r'));
            body.push('\n');
        }
    }
    if let Some(done) = name {
        result.insert(done, body.trim_end().to_owned());
    }
    result
}

pub fn block<'a>(map: &'a HashMap<String, String>, name: &str) -> &'a str {
    map.get(name).map(String::as_str).unwrap_or("")
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum PrivilegeKind {
    Root,
    /// `sudo` without a password.
    SudoNoPassword,
    /// `doas` without a password.
    Doas,
    /// The user can sudo but needs a password; elevated only once entered.
    SudoPassword,
    #[default]
    None,
}

/// Cheap to clone: take a copy out of the session's lock before running
/// something, so one slow command never holds up the other panels.
#[derive(Default, Clone)]
pub struct Privilege {
    pub kind: PrivilegeKind,
    pub password: Option<Zeroizing<String>>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeStatus {
    pub kind: PrivilegeKind,
    /// True when elevated commands can run right now.
    pub elevated: bool,
    /// True when entering a password would make elevation possible.
    pub can_unlock: bool,
}

impl Privilege {
    pub fn status(&self) -> PrivilegeStatus {
        PrivilegeStatus { kind: self.kind, elevated: self.available(), can_unlock: self.kind == PrivilegeKind::SudoPassword && self.password.is_none() }
    }

    pub fn available(&self) -> bool {
        match self.kind {
            PrivilegeKind::Root | PrivilegeKind::SudoNoPassword | PrivilegeKind::Doas => true,
            PrivilegeKind::SudoPassword => self.password.is_some(),
            PrivilegeKind::None => false,
        }
    }

    /// The command and stdin prefix that run a script with root rights.
    fn wrap(&self) -> Option<(&'static str, Option<Zeroizing<String>>)> {
        match self.kind {
            PrivilegeKind::Root => Some(("sh -s", None)),
            PrivilegeKind::SudoNoPassword => Some(("sudo -n sh -s", None)),
            PrivilegeKind::Doas => Some(("doas -n sh -s", None)),
            PrivilegeKind::SudoPassword => {
                // sudo reads the password line from stdin one byte at a time,
                // then `sh -s` reads the rest of stdin as the script.
                self.password.as_ref().map(|p| ("sudo -S -p '' sh -s", Some(Zeroizing::new(format!("{}\n", p.as_str())))))
            }
            PrivilegeKind::None => None,
        }
    }
}

fn sudo_failure(output: &ExecOutput) -> Option<AppError> {
    let text = output.stderr.to_lowercase();
    if text.contains("incorrect password") || text.contains("sorry, try again") {
        return Some(AppError::PermissionDenied("The sudo password was not accepted".into()));
    }
    if text.contains("you must have a tty") || text.contains("sorry, you must have a tty") {
        return Some(AppError::PermissionDenied("sudo on this server requires a terminal (requiretty); run the command in the terminal instead".into()));
    }
    if text.contains("is not in the sudoers") || text.contains("may not run sudo") || text.contains("not allowed to execute") {
        return Some(AppError::PermissionDenied("This user is not allowed to use sudo".into()));
    }
    if text.contains("a password is required") {
        return Some(AppError::PermissionDenied("sudo asked for a password".into()));
    }
    None
}

/// Non-root users on Debian and others have no sbin folders on their PATH over
/// SSH, so tools like ufw, nft, iptables and sshd would look "not installed".
const PATH_FIX: &str = "PATH=\"$PATH:/usr/local/sbin:/usr/sbin:/sbin\"; export PATH\n";

fn with_path(script: &str) -> String {
    format!("{PATH_FIX}{script}")
}

/// Runs a script as the logged-in user.
pub async fn run(remote: &dyn Remote, script: &str, timeout: Duration) -> AppResult<ExecOutput> {
    remote.exec("sh -s", Some(with_path(script).as_bytes()), timeout).await
}

/// Runs a script with root rights when they are available, otherwise as the
/// user. Returns whether it really ran elevated.
pub async fn run_best(remote: &dyn Remote, privilege: &Privilege, script: &str, timeout: Duration) -> AppResult<(ExecOutput, bool)> {
    match privilege.wrap() {
        Some((command, prefix)) => {
            let mut stdin = Zeroizing::new(prefix.map(|p| p.as_bytes().to_vec()).unwrap_or_default());
            stdin.extend_from_slice(with_path(script).as_bytes());
            let output = remote.exec(command, Some(&stdin), timeout).await?;
            if let Some(error) = sudo_failure(&output) {
                if privilege.kind == PrivilegeKind::SudoPassword {
                    return Err(error);
                }
                return Ok((run(remote, script, timeout).await?, false));
            }
            Ok((output, true))
        }
        None => Ok((run(remote, script, timeout).await?, false)),
    }
}

/// The command and stdin that run a script with the best rights available, for
/// output that is streamed instead of awaited.
pub fn best_command(privilege: &Privilege, script: &str) -> (&'static str, Zeroizing<Vec<u8>>) {
    let (command, prefix) = privilege.wrap().unwrap_or(("sh -s", None));
    let mut stdin = Zeroizing::new(prefix.map(|p| p.as_bytes().to_vec()).unwrap_or_default());
    stdin.extend_from_slice(with_path(script).as_bytes());
    (command, stdin)
}

/// Runs a script that must have root rights, or fails with a clear message.
pub async fn run_elevated(remote: &dyn Remote, privilege: &Privilege, script: &str, timeout: Duration) -> AppResult<ExecOutput> {
    let Some((command, prefix)) = privilege.wrap() else {
        return Err(AppError::PermissionDenied(match privilege.kind {
            PrivilegeKind::SudoPassword => "This needs administrator rights. Unlock admin access with your sudo password first.".into(),
            _ => "This needs root rights, and this user cannot use sudo".into(),
        }));
    };
    let mut stdin = Zeroizing::new(prefix.map(|p| p.as_bytes().to_vec()).unwrap_or_default());
    stdin.extend_from_slice(with_path(script).as_bytes());
    let output = remote.exec(command, Some(&stdin), timeout).await?;
    if let Some(error) = sudo_failure(&output) {
        return Err(error);
    }
    Ok(output)
}

/// Turns a failed command into an error with the most useful line of output.
pub fn check(output: ExecOutput, what: &str) -> AppResult<ExecOutput> {
    if output.ok() {
        return Ok(output);
    }
    let text = if output.stderr.trim().is_empty() { &output.stdout } else { &output.stderr };
    let line = text.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("no details");
    let lower = line.to_lowercase();
    if lower.contains("permission denied") || lower.contains("access denied") || lower.contains("not permitted") || lower.contains("interactive authentication required") {
        return Err(AppError::PermissionDenied(format!("{what}: {line}")));
    }
    Err(AppError::msg(format!("{what} failed: {line}")))
}

/// A number from text, or a default.
pub fn num<T: std::str::FromStr>(text: &str, default: T) -> T {
    text.trim().parse().unwrap_or(default)
}

#[cfg(test)]
pub mod fake {
    //! A remote that answers from canned outputs, keyed by a substring of the script.
    use super::*;
    use std::sync::Mutex;

    pub struct FakeRemote {
        pub answers: Vec<(String, ExecOutput)>,
        pub calls: Mutex<Vec<(String, String)>>,
    }

    impl Default for FakeRemote {
        fn default() -> Self {
            Self::new()
        }
    }

    impl FakeRemote {
        pub fn new() -> Self {
            FakeRemote { answers: Vec::new(), calls: Mutex::new(Vec::new()) }
        }
        pub fn answer(mut self, needle: &str, stdout: &str) -> Self {
            self.answers.push((needle.into(), ExecOutput { stdout: stdout.into(), stderr: String::new(), code: Some(0) }));
            self
        }
        pub fn answer_full(mut self, needle: &str, output: ExecOutput) -> Self {
            self.answers.push((needle.into(), output));
            self
        }
    }

    #[async_trait]
    impl Remote for FakeRemote {
        async fn exec(&self, command: &str, stdin: Option<&[u8]>, _timeout: Duration) -> AppResult<ExecOutput> {
            let script = String::from_utf8_lossy(stdin.unwrap_or_default()).into_owned();
            self.calls.lock().unwrap().push((command.to_owned(), script.clone()));
            for (needle, output) in &self.answers {
                if script.contains(needle.as_str()) || command.contains(needle.as_str()) {
                    return Ok(ExecOutput { stdout: output.stdout.clone(), stderr: output.stderr.clone(), code: output.code });
                }
            }
            Ok(ExecOutput { stdout: String::new(), stderr: "not faked".into(), code: Some(127) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeRemote;
    use super::*;

    #[test]
    fn splits_blocks() {
        let out = format!("noise\n{MARKER}a\none\ntwo\n\n{MARKER}b\r\n{MARKER}c\nthree\r\n");
        let map = blocks(&out);
        assert_eq!(map["a"], "one\ntwo");
        assert_eq!(map["b"], "");
        assert_eq!(map["c"], "three");
        assert_eq!(block(&map, "missing"), "");
    }

    #[tokio::test]
    async fn sudo_password_goes_first_on_stdin() {
        let remote = FakeRemote::new().answer("sudo -S", "ok");
        let privilege = Privilege { kind: PrivilegeKind::SudoPassword, password: Some(Zeroizing::new("pw".into())) };
        let output = run_elevated(&remote, &privilege, "echo hi", Duration::from_secs(1)).await.unwrap();
        assert_eq!(output.stdout, "ok");
        let calls = remote.calls.lock().unwrap();
        assert_eq!(calls[0].1, format!("pw\n{PATH_FIX}echo hi"));
    }

    #[tokio::test]
    async fn elevated_without_rights_is_a_clear_error() {
        let remote = FakeRemote::new();
        let privilege = Privilege { kind: PrivilegeKind::SudoPassword, password: None };
        let error = run_elevated(&remote, &privilege, "x", Duration::from_secs(1)).await.unwrap_err();
        assert!(error.to_string().contains("Unlock admin access"));
    }

    #[tokio::test]
    async fn wrong_sudo_password_is_reported() {
        let remote =
            FakeRemote::new().answer_full("sudo -S", ExecOutput { stdout: String::new(), stderr: "Sorry, try again.\nsudo: 3 incorrect password attempts".into(), code: Some(1) });
        let privilege = Privilege { kind: PrivilegeKind::SudoPassword, password: Some(Zeroizing::new("bad".into())) };
        let error = run_best(&remote, &privilege, "x", Duration::from_secs(1)).await.unwrap_err();
        assert!(matches!(error, AppError::PermissionDenied(_)));
    }

    #[test]
    fn failed_commands_explain_themselves() {
        let denied = ExecOutput { stdout: String::new(), stderr: "Failed to restart nginx.service: Access denied\n".into(), code: Some(1) };
        assert!(matches!(check(denied, "Restart"), Err(AppError::PermissionDenied(_))));
        let other = ExecOutput { stdout: "line1\nUnit foo.service not found.\n".into(), stderr: String::new(), code: Some(5) };
        assert_eq!(check(other, "Start").unwrap_err().to_string(), "Start failed: Unit foo.service not found.");
    }
}
