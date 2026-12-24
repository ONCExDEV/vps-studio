//! SSH connections: connecting (optionally through a jump host), verifying the
//! host key, every way of logging in, and running commands on their own
//! channels. Anything that needs the user (a host key to confirm, a password,
//! a 2FA code) goes through a [`Prompter`], so the UI can ask and answer.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg};
use russh::{ChannelMsg, MethodKind};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::hostkeys::{self, HostKeyCheck};
use crate::paths;
use crate::store::{AuthMethod, Connection};

/// A question the connection needs answered by the user.
#[derive(Serialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Prompt {
    #[serde(rename_all = "camelCase")]
    HostKey { host: String, port: u16, key_type: String, fingerprint: String, expected: Option<String> },
    #[serde(rename_all = "camelCase")]
    Password { target: String, retry: bool },
    #[serde(rename_all = "camelCase")]
    Passphrase { key_path: String, retry: bool },
    #[serde(rename_all = "camelCase")]
    KeyboardInteractive { target: String, name: String, instructions: String, prompts: Vec<InteractivePrompt> },
}

#[derive(Serialize, Clone, Debug)]
pub struct InteractivePrompt {
    pub text: String,
    pub echo: bool,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Answer {
    pub accept: bool,
    pub values: Vec<String>,
    pub remember: bool,
}

/// Progress the UI can show while connecting.
#[derive(Serialize, Clone, Debug)]
#[serde(tag = "step", rename_all = "camelCase")]
pub enum Progress {
    Connecting { target: String },
    Authenticating { method: String },
    Banner { text: String },
}

#[async_trait]
pub trait Prompter: Send + Sync {
    /// `None` means the user cancelled.
    async fn ask(&self, prompt: Prompt) -> Option<Answer>;
    fn progress(&self, progress: Progress);
}

#[derive(Clone, Debug)]
pub struct ConnectOptions {
    pub connect_timeout: Duration,
    pub keepalive: Duration,
    pub use_openssh_known_hosts: bool,
    pub try_agent: bool,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        ConnectOptions { connect_timeout: Duration::from_secs(15), keepalive: Duration::from_secs(20), use_openssh_known_hosts: true, try_agent: true }
    }
}

/// Secrets known before connecting (from the vault).
#[derive(Default)]
pub struct Credentials {
    pub password: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
}

/// Secrets the user typed and asked to remember.
#[derive(Default, Debug)]
pub struct Learned {
    pub password: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
}

pub struct ClientHandler {
    host: String,
    port: u16,
    use_openssh: bool,
    prompter: Arc<dyn Prompter>,
    rejected: Arc<std::sync::Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let public = match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            russh::keys::PublicKeyOrCertificate::Certificate(cert) => cert.public_key().clone().into(),
        };
        let (fingerprint, key_type, expected) = match hostkeys::check(&self.host, self.port, &public, self.use_openssh) {
            HostKeyCheck::Trusted => return Ok(true),
            HostKeyCheck::Unknown { fingerprint, key_type } => (fingerprint, key_type, None),
            HostKeyCheck::Changed { fingerprint, expected, key_type } => (fingerprint, key_type, Some(expected)),
        };
        let changed = expected.is_some();
        let answer = self.prompter.ask(Prompt::HostKey { host: self.host.clone(), port: self.port, key_type, fingerprint, expected }).await;
        if answer.as_ref().is_some_and(|a| a.accept) {
            let _ = hostkeys::remember(&self.host, self.port, &public, "user");
            return Ok(true);
        }
        *self.rejected.lock().unwrap() =
            Some(if changed { "The server's host key has changed and was not accepted".into() } else { "The server's host key was not accepted".into() });
        Ok(false)
    }

    async fn auth_banner(&mut self, banner: &str, _session: &mut client::Session) -> Result<(), Self::Error> {
        let text = banner.trim();
        if !text.is_empty() {
            self.prompter.progress(Progress::Banner { text: text.chars().take(4000).collect() });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub code: Option<u32>,
}

impl ExecOutput {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

const MAX_EXEC_OUTPUT: usize = 64 * 1024 * 1024;

/// One authenticated SSH connection (and the jump host it runs through, if any).
pub struct SshConnection {
    handle: Mutex<client::Handle<ClientHandler>>,
    _jump: Option<Box<SshConnection>>,
}

fn client_config(options: &ConnectOptions) -> Arc<client::Config> {
    Arc::new(client::Config { keepalive_interval: Some(options.keepalive), keepalive_max: 3, nodelay: true, inactivity_timeout: None, ..Default::default() })
}

impl SshConnection {
    /// Connects and logs in. `jump` is an already open connection to hop through.
    pub async fn connect(
        connection: &Connection,
        credentials: Credentials,
        options: &ConnectOptions,
        prompter: Arc<dyn Prompter>,
        jump: Option<SshConnection>,
    ) -> AppResult<(SshConnection, Learned)> {
        let target = format!("{}@{}:{}", connection.username, connection.host, connection.port);
        prompter.progress(Progress::Connecting { target: target.clone() });
        let rejected = Arc::new(std::sync::Mutex::new(None));
        let handler = ClientHandler {
            host: connection.host.clone(),
            port: connection.port,
            use_openssh: options.use_openssh_known_hosts,
            prompter: prompter.clone(),
            rejected: rejected.clone(),
        };
        let config = client_config(options);

        let connecting = async {
            match &jump {
                Some(via) => {
                    let channel = via
                        .handle
                        .lock()
                        .await
                        .channel_open_direct_tcpip(connection.host.clone(), connection.port as u32, "127.0.0.1", 0)
                        .await
                        .map_err(|e| AppError::msg(format!("The jump host could not reach {}: {e}", connection.host)))?;
                    client::connect_stream(config, channel.into_stream(), handler).await.map_err(AppError::from)
                }
                None => {
                    client::connect(config, (connection.host.as_str(), connection.port), handler).await.map_err(|e| friendly_connect_error(e, &connection.host, connection.port))
                }
            }
        };
        // The host key question can take as long as the user needs; only the
        // network part is limited, which is why the timeout is generous.
        let handle = match tokio::time::timeout(options.connect_timeout + Duration::from_secs(600), connecting).await {
            Ok(Ok(handle)) => handle,
            Ok(Err(error)) => {
                if let Some(reason) = rejected.lock().unwrap().take() {
                    return Err(AppError::HostKey(reason));
                }
                return Err(error);
            }
            Err(_) => return Err(AppError::Timeout(format!("{} did not answer in time", connection.host))),
        };

        let mut handle = handle;
        let learned = authenticate(&mut handle, connection, credentials, options, prompter.as_ref(), &target).await?;
        Ok((SshConnection { handle: Mutex::new(handle), _jump: jump.map(Box::new) }, learned))
    }

    pub async fn is_closed(&self) -> bool {
        self.handle.lock().await.is_closed()
    }

    pub async fn open_session(&self) -> AppResult<russh::Channel<client::Msg>> {
        Ok(self.handle.lock().await.channel_open_session().await?)
    }

    pub async fn open_direct_tcpip(&self, host: &str, port: u16) -> AppResult<russh::Channel<client::Msg>> {
        use russh::ChannelOpenFailure as F;
        match self.handle.lock().await.channel_open_direct_tcpip(host.to_owned(), port as u32, "127.0.0.1", 0).await {
            Ok(channel) => Ok(channel),
            Err(russh::Error::ChannelOpenFailure(reason)) => Err(AppError::msg(match reason {
                F::ConnectFailed => format!("Nothing answers on {host}:{port} as seen from the server. Is the program running and listening on that address?"),
                F::AdministrativelyProhibited => "The server does not allow tunnels (AllowTcpForwarding is off in its sshd configuration).".to_owned(),
                F::ResourceShortage => "The server has too many open channels right now.".to_owned(),
                F::UnknownChannelType => "The server does not support tunnels.".to_owned(),
                F::Other { reason, .. } => format!("The server refused the tunnel: {reason}"),
            })),
            Err(other) => Err(other.into()),
        }
    }

    /// Runs a command on its own channel and collects its output.
    pub async fn exec(&self, command: &str, stdin: Option<&[u8]>, timeout: Duration) -> AppResult<ExecOutput> {
        let run = async {
            let mut channel = OpenChannel(Some(self.open_session().await?));
            channel.exec(true, command.as_bytes().to_vec()).await?;
            if let Some(input) = stdin {
                channel.data(input).await?;
            }
            channel.eof().await?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut code = None;
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                    ChannelMsg::ExitSignal { .. } => code = code.or(Some(255)),
                    ChannelMsg::Close => break,
                    _ => {}
                }
                if stdout.len() + stderr.len() > MAX_EXEC_OUTPUT {
                    return Err(AppError::msg("The command produced too much output"));
                }
            }
            channel.finished();
            Ok(ExecOutput { stdout: String::from_utf8_lossy(&stdout).into_owned(), stderr: String::from_utf8_lossy(&stderr).into_owned(), code })
        };
        tokio::time::timeout(timeout, run).await.map_err(|_| AppError::Timeout("The server took too long to answer".into()))?
    }

    pub async fn disconnect(&self) {
        let handle = self.handle.lock().await;
        let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    }
}

/// A channel that is closed when the work on it is stopped halfway (cancelled,
/// timed out, no longer followed). russh does not do that by itself, and then
/// the command keeps running on the server and keeps its session slot.
pub struct OpenChannel(pub Option<russh::Channel<client::Msg>>);

impl OpenChannel {
    /// The server closed it already; nothing left to do.
    pub fn finished(&mut self) {
        self.0 = None;
    }
}

impl std::ops::Deref for OpenChannel {
    type Target = russh::Channel<client::Msg>;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("channel in use")
    }
}

impl std::ops::DerefMut for OpenChannel {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("channel in use")
    }
}

impl Drop for OpenChannel {
    fn drop(&mut self) {
        let (Some(channel), Ok(runtime)) = (self.0.take(), tokio::runtime::Handle::try_current()) else { return };
        runtime.spawn(async move {
            let _ = channel.close().await;
        });
    }
}

fn friendly_connect_error(error: russh::Error, host: &str, port: u16) -> AppError {
    match &error {
        russh::Error::IO(io) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => AppError::msg(format!("{host} refused the connection on port {port}. Is SSH running there, and is this the right port?")),
            std::io::ErrorKind::TimedOut => AppError::Timeout(format!("{host} did not answer. Check the address and your network.")),
            _ if io.to_string().contains("resolve") || io.to_string().contains("No such host") => AppError::msg(format!("The name {host} could not be found. Check the spelling.")),
            _ => AppError::msg(format!("Could not reach {host}:{port}: {io}")),
        },
        _ => AppError::from(error),
    }
}

/// Candidate private keys when none is configured.
fn default_key_paths() -> Vec<std::path::PathBuf> {
    let Some(dir) = paths::ssh_dir() else { return Vec::new() };
    ["id_ed25519", "id_ecdsa", "id_rsa"].iter().map(|name| dir.join(name)).filter(|p| p.exists()).collect()
}

fn is_encrypted_key_error(error: &russh::keys::Error) -> bool {
    let text = error.to_string().to_lowercase();
    matches!(error, russh::keys::Error::KeyIsEncrypted) || text.contains("encrypted") || text.contains("passphrase") || text.contains("decrypt")
}

async fn load_key(path: &std::path::Path, passphrase: Option<&str>) -> Result<PrivateKey, russh::keys::Error> {
    let path = path.to_owned();
    let passphrase = passphrase.map(str::to_owned);
    tokio::task::spawn_blocking(move || russh::keys::load_secret_key(&path, passphrase.as_deref())).await.unwrap_or(Err(russh::keys::Error::KeyIsEncrypted))
}

async fn try_key(handle: &mut client::Handle<ClientHandler>, user: &str, key: PrivateKey) -> AppResult<AuthResult> {
    let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
    Ok(handle.authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash)).await?)
}

#[cfg(unix)]
async fn agent_identities() -> Option<(russh::keys::agent::client::AgentClient<tokio::net::UnixStream>, Vec<russh::keys::agent::AgentIdentity>)> {
    let mut agent = russh::keys::agent::client::AgentClient::connect_env().await.ok()?;
    let ids = agent.request_identities().await.ok()?;
    Some((agent, ids))
}

#[cfg(windows)]
async fn agent_identities() -> Option<(russh::keys::agent::client::AgentClient<Box<dyn AgentStream>>, Vec<russh::keys::agent::AgentIdentity>)> {
    // The Windows OpenSSH agent first, then PuTTY's Pageant.
    if let Ok(pipe) = tokio::net::windows::named_pipe::ClientOptions::new().open(r"\\.\pipe\openssh-ssh-agent") {
        let mut agent = russh::keys::agent::client::AgentClient::connect(Box::new(pipe) as Box<dyn AgentStream>);
        if let Ok(ids) = agent.request_identities().await {
            if !ids.is_empty() {
                return Some((agent, ids));
            }
        }
    }
    let stream = pageant::PageantStream::new().await.ok()?;
    let mut agent = russh::keys::agent::client::AgentClient::connect(Box::new(stream) as Box<dyn AgentStream>);
    let ids = agent.request_identities().await.ok()?;
    Some((agent, ids))
}

#[cfg(windows)]
pub trait AgentStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
#[cfg(windows)]
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AgentStream for T {}

async fn try_agent(handle: &mut client::Handle<ClientHandler>, user: &str) -> AppResult<Option<AuthResult>> {
    let Some((mut agent, identities)) = agent_identities().await else { return Ok(None) };
    let mut last = None;
    for identity in identities {
        let key = match &identity {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => key.clone(),
            russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => certificate.public_key().clone().into(),
        };
        let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
        match handle.authenticate_publickey_with(user, key, hash, &mut agent).await {
            Ok(result) => {
                if result.success() {
                    return Ok(Some(result));
                }
                last = Some(result);
            }
            Err(_) => continue,
        }
    }
    Ok(last)
}

fn looks_like_password_prompt(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("password") || lower.contains("passwort") || lower.contains("wachtwoord") || lower.contains("mot de passe")
}

/// The whole login: whichever method the connection uses first, then whatever
/// the server still wants (for example a 2FA code after a key).
async fn authenticate(
    handle: &mut client::Handle<ClientHandler>,
    connection: &Connection,
    credentials: Credentials,
    options: &ConnectOptions,
    prompter: &dyn Prompter,
    target: &str,
) -> AppResult<Learned> {
    let user = connection.username.as_str();
    let mut learned = Learned::default();
    let mut password = credentials.password;
    let mut passphrase = credentials.passphrase;
    let mut remaining: Vec<MethodKind> = vec![MethodKind::PublicKey, MethodKind::KeyboardInteractive, MethodKind::Password];
    let mut tried_key = false;
    let mut tried_agent = false;
    let mut password_failures = 0;
    let mut interactive_failures = 0;

    // Step 1: the method the user picked.
    let first = match connection.auth {
        AuthMethod::Agent => {
            prompter.progress(Progress::Authenticating { method: "agent".into() });
            tried_agent = true;
            try_agent(handle, user).await?
        }
        AuthMethod::Key => None,
        AuthMethod::Password => None,
    };
    let mut result = first;

    loop {
        if let Some(AuthResult::Success) = result {
            return Ok(learned);
        }
        if let Some(AuthResult::Failure { remaining_methods, .. }) = &result {
            if !remaining_methods.is_empty() {
                remaining = remaining_methods.to_vec();
            }
        }

        let wants_key = remaining.contains(&MethodKind::PublicKey);
        if wants_key && !tried_key && connection.auth != AuthMethod::Password {
            tried_key = true;
            let paths: Vec<std::path::PathBuf> = if connection.key_path.trim().is_empty() { default_key_paths() } else { vec![paths::expand_home(&connection.key_path)] };
            if connection.auth == AuthMethod::Key && paths.is_empty() {
                return Err(AppError::AuthFailed(if connection.key_path.trim().is_empty() {
                    "No key file was set and none was found in ~/.ssh".into()
                } else {
                    format!("The key file {} does not exist", connection.key_path)
                }));
            }
            prompter.progress(Progress::Authenticating { method: "key".into() });
            let mut outcome = None;
            for path in paths {
                if !path.exists() {
                    return Err(AppError::AuthFailed(format!("The key file {} does not exist", path.display())));
                }
                let mut retry = false;
                let key = loop {
                    match load_key(&path, passphrase.as_deref().map(|s| s.as_str())).await {
                        Ok(key) => break Some(key),
                        Err(error) if is_encrypted_key_error(&error) => {
                            let answer = prompter.ask(Prompt::Passphrase { key_path: path.display().to_string(), retry }).await.ok_or(AppError::Cancelled)?;
                            let value = Zeroizing::new(answer.values.first().cloned().unwrap_or_default());
                            if answer.remember {
                                learned.passphrase = Some(value.clone());
                            }
                            passphrase = Some(value);
                            retry = true;
                        }
                        Err(error) => {
                            if connection.auth == AuthMethod::Key {
                                return Err(AppError::AuthFailed(format!("The key {} could not be read: {error}", path.display())));
                            }
                            break None;
                        }
                    }
                };
                if let Some(key) = key {
                    let attempt = try_key(handle, user, key).await?;
                    let success = attempt.success();
                    outcome = Some(attempt);
                    if success {
                        break;
                    }
                    if let Some(AuthResult::Failure { partial_success: true, .. }) = &outcome {
                        break;
                    }
                }
            }
            if let Some(found) = outcome {
                result = Some(found);
                continue;
            }
        }

        if wants_key && !tried_agent && options.try_agent && connection.auth == AuthMethod::Key {
            tried_agent = true;
            if let Some(found) = try_agent(handle, user).await? {
                result = Some(found);
                continue;
            }
        }

        if remaining.contains(&MethodKind::KeyboardInteractive) {
            prompter.progress(Progress::Authenticating { method: "keyboard-interactive".into() });
            let mut response = handle.authenticate_keyboard_interactive_start(user, None).await?;
            let mut used_password = false;
            loop {
                match response {
                    KeyboardInteractiveAuthResponse::Success => return Ok(learned),
                    KeyboardInteractiveAuthResponse::Failure { remaining_methods, partial_success } => {
                        if !partial_success {
                            interactive_failures += 1;
                            if used_password {
                                password_failures += 1;
                                password = None;
                                learned.password = None;
                            }
                        }
                        result = Some(AuthResult::Failure { remaining_methods, partial_success });
                        break;
                    }
                    KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                        if prompts.is_empty() {
                            response = handle.authenticate_keyboard_interactive_respond(Vec::new()).await?;
                            continue;
                        }
                        // A single hidden password question is answered with the known password.
                        let only_password = prompts.len() == 1 && !prompts[0].echo && looks_like_password_prompt(&prompts[0].prompt);
                        let known = if only_password && !used_password { password.as_ref() } else { None };
                        let answers = if let Some(known) = known {
                            used_password = true;
                            vec![known.to_string()]
                        } else {
                            let answer = prompter
                                .ask(Prompt::KeyboardInteractive {
                                    target: target.to_owned(),
                                    name,
                                    instructions,
                                    prompts: prompts.iter().map(|p| InteractivePrompt { text: p.prompt.clone(), echo: p.echo }).collect(),
                                })
                                .await
                                .ok_or(AppError::Cancelled)?;
                            if only_password {
                                used_password = true;
                                let typed = Zeroizing::new(answer.values.first().cloned().unwrap_or_default());
                                if answer.remember {
                                    learned.password = Some(typed.clone());
                                }
                                password = Some(typed);
                            }
                            let mut values = answer.values;
                            values.resize(prompts.len(), String::new());
                            values
                        };
                        response = handle.authenticate_keyboard_interactive_respond(answers).await?;
                    }
                }
            }
            if password_failures >= 3 {
                return Err(AppError::AuthFailed("The password was rejected three times".into()));
            }
            if interactive_failures >= 3 {
                return Err(AppError::AuthFailed("The server rejected the answers three times".into()));
            }
            continue;
        }

        if remaining.contains(&MethodKind::Password) {
            prompter.progress(Progress::Authenticating { method: "password".into() });
            let value = match password.take() {
                Some(value) => value,
                None => {
                    let answer = prompter.ask(Prompt::Password { target: target.to_owned(), retry: password_failures > 0 }).await.ok_or(AppError::Cancelled)?;
                    let typed = Zeroizing::new(answer.values.first().cloned().unwrap_or_default());
                    if answer.remember {
                        learned.password = Some(typed.clone());
                    }
                    typed
                }
            };
            let attempt = handle.authenticate_password(user, value.as_str()).await?;
            if attempt.success() {
                return Ok(learned);
            }
            if let AuthResult::Failure { partial_success: true, .. } = attempt {
                password = Some(value);
                remaining.retain(|m| *m != MethodKind::Password);
                result = Some(attempt);
                continue;
            }
            password_failures += 1;
            learned.password = None;
            if password_failures >= 3 {
                return Err(AppError::AuthFailed("The password was rejected three times".into()));
            }
            result = Some(attempt);
            continue;
        }

        let offered: Vec<&str> = remaining.iter().map(<&str>::from).collect();
        return Err(AppError::AuthFailed(match connection.auth {
            AuthMethod::Agent => "None of the keys in your SSH agent were accepted".into(),
            AuthMethod::Key => "The server did not accept this key".into(),
            AuthMethod::Password if offered.iter().all(|m| *m == "publickey") => "This server only accepts SSH keys, not passwords. Choose a key in the server settings.".into(),
            AuthMethod::Password => format!("The server rejected the login (it accepts: {})", offered.join(", ")),
        }));
    }
}

/// Quotes a value for a POSIX shell.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_for_the_shell() {
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }

    #[test]
    fn recognises_password_prompts() {
        assert!(looks_like_password_prompt("Password: "));
        assert!(looks_like_password_prompt("root@host's password:"));
        assert!(!looks_like_password_prompt("Verification code: "));
    }
}
