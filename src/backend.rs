//! Process-wide state shared by the UI and the MCP server: the vault, the
//! live sessions with their monitors, and questions a connection is waiting on.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::monitor::{Level, Monitor, Transition};
use crate::session::Session;
use crate::settings::Settings;
use crate::ssh::{Answer, ConnectOptions, Credentials, Progress, Prompt, Prompter, SshConnection};
use crate::store::{self, Connection};
use crate::system::{self, profile};
use crate::vault::Vault;

/// A connected server.
pub struct Live {
    pub session: Arc<Session>,
    pub monitor: Arc<Monitor>,
    pub connection: Connection,
}

impl Live {
    pub fn id(&self) -> &str {
        &self.session.id
    }
    pub fn name(&self) -> &str {
        &self.session.name
    }
}

/// A question shown to the user while connecting.
pub struct PendingPrompt {
    pub id: u64,
    pub prompt: Prompt,
    pub reply: Option<oneshot::Sender<Option<Answer>>>,
}

#[derive(Clone, Debug)]
pub enum Notice {
    Info(String),
    Success(String),
    Warning(String),
    Error(String),
}

#[derive(Clone, Debug)]
pub struct AiEvent {
    pub time_ms: u64,
    pub tool: String,
    pub server: String,
    pub detail: String,
    pub ok: bool,
}

pub struct Backend {
    pub ctx: egui::Context,
    pub vault: Mutex<Option<Vault>>,
    pub vault_error: Mutex<Option<String>>,
    pub sessions: RwLock<Vec<Arc<Live>>>,
    pub prompts: Mutex<VecDeque<PendingPrompt>>,
    pub progress: Mutex<Option<String>>,
    pub notices: Mutex<Vec<Notice>>,
    pub settings: Arc<RwLock<Settings>>,
    pub ai_events: Mutex<VecDeque<AiEvent>>,
    pub mcp_status: Mutex<String>,
    next_prompt: std::sync::atomic::AtomicU64,
}

impl Backend {
    pub fn new(ctx: egui::Context) -> Arc<Backend> {
        let (vault, vault_error) = match Vault::load() {
            Ok(v) => (Some(v), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Arc::new(Backend {
            ctx,
            vault: Mutex::new(vault),
            vault_error: Mutex::new(vault_error),
            sessions: RwLock::new(Vec::new()),
            prompts: Mutex::new(VecDeque::new()),
            progress: Mutex::new(None),
            notices: Mutex::new(Vec::new()),
            settings: Arc::new(RwLock::new(Settings::load())),
            ai_events: Mutex::new(VecDeque::new()),
            mcp_status: Mutex::new(String::new()),
            next_prompt: std::sync::atomic::AtomicU64::new(1),
        })
    }

    pub fn notify(&self, notice: Notice) {
        self.notices.lock().push(notice);
        self.ctx.request_repaint();
    }

    pub fn with_vault<T>(&self, f: impl FnOnce(&mut Vault) -> AppResult<T>) -> AppResult<T> {
        let mut guard = self.vault.lock();
        let vault = guard.as_mut().ok_or_else(|| AppError::msg(self.vault_error.lock().clone().unwrap_or_else(|| "The vault is not available".into())))?;
        f(vault)
    }

    pub fn session(&self, id: &str) -> Option<Arc<Live>> {
        self.sessions.read().iter().find(|l| l.session.id == id).cloned()
    }

    /// Finds a connected server by session id, saved name, host or target.
    pub fn find(&self, needle: &str) -> Option<Arc<Live>> {
        let needle = needle.trim().to_lowercase();
        let list = self.sessions.read();
        list.iter()
            .find(|l| l.session.id == needle)
            .or_else(|| list.iter().find(|l| l.session.name.to_lowercase() == needle))
            .or_else(|| list.iter().find(|l| l.connection.host.to_lowercase() == needle))
            .or_else(|| list.iter().find(|l| l.session.target.to_lowercase().contains(&needle)))
            .or_else(|| if list.len() == 1 && needle.is_empty() { list.first() } else { None })
            .cloned()
    }

    pub fn log_ai(&self, tool: &str, server: &str, detail: &str, ok: bool) {
        let mut events = self.ai_events.lock();
        if events.len() == 200 {
            events.pop_front();
        }
        events.push_back(AiEvent { time_ms: store::now_ms(), tool: tool.into(), server: server.into(), detail: detail.chars().take(200).collect(), ok });
        store::audit(server, &format!("ai.{tool}"), detail, ok, "");
        self.ctx.request_repaint();
    }

    fn credentials_for(&self, connection: &Connection) -> AppResult<Credentials> {
        if connection.id.is_empty() {
            return Ok(Credentials::default());
        }
        self.with_vault(|v| {
            Ok(Credentials {
                password: v.get(&store::secret_name(&connection.id, "password"))?,
                passphrase: v.get(&store::secret_name(&connection.id, "passphrase"))?,
            })
        })
    }

    pub fn save_secret(&self, connection_id: &str, kind: &str, value: Option<&str>) -> AppResult<()> {
        self.with_vault(|v| v.set(&store::secret_name(connection_id, kind), value))
    }

    pub fn has_secret(&self, connection_id: &str, kind: &str) -> bool {
        self.vault.lock().as_ref().map(|v| v.has(&store::secret_name(connection_id, kind))).unwrap_or(false)
    }

    fn connect_chain<'a>(
        self: &'a Arc<Self>,
        connection: Connection,
        credentials: Credentials,
        options: &'a ConnectOptions,
        prompter: Arc<UiPrompter>,
        depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<SshConnection>> + Send + 'a>> {
        Box::pin(async move {
            let jump = match connection.jump_id.as_deref() {
                Some(jump_id) if depth < 3 => {
                    let via = store::get_connection(jump_id)?;
                    let via_credentials = self.credentials_for(&via)?;
                    Some(self.connect_chain(via, via_credentials, options, prompter.clone(), depth + 1).await?)
                }
                Some(_) => return Err(AppError::msg("Too many jump hosts in a row (at most 3)")),
                None => None,
            };
            let (ssh, learned) = SshConnection::connect(&connection, credentials, options, prompter, jump).await?;
            if !connection.id.is_empty() {
                for (kind, value) in [("password", learned.password), ("passphrase", learned.passphrase)] {
                    if let Some(value) = value {
                        let _ = self.save_secret(&connection.id, kind, Some(value.as_str()));
                    }
                }
            }
            Ok(ssh)
        })
    }

    /// Connects to a saved server (or a one-off one with an empty id).
    pub async fn connect(self: &Arc<Self>, connection: Connection, password: Option<String>) -> AppResult<Arc<Live>> {
        let settings = self.settings.read().clone();
        let mut credentials = self.credentials_for(&connection)?;
        if let Some(password) = password.filter(|p| !p.is_empty()) {
            credentials.password = Some(Zeroizing::new(password));
        }
        let options = ConnectOptions {
            connect_timeout: Duration::from_secs(settings.connect_timeout.clamp(3, 120)),
            keepalive: Duration::from_secs(settings.keepalive.clamp(5, 300)),
            use_openssh_known_hosts: settings.use_openssh_known_hosts,
            try_agent: settings.try_agent,
        };
        let login_password = credentials.password.clone();
        let prompter = Arc::new(UiPrompter { backend: Arc::downgrade(self) });
        let result = async {
            let ssh = self.connect_chain(connection.clone(), credentials, &options, prompter, 0).await?;
            *self.progress.lock() = Some("Reading the system".into());
            let profile = profile::probe(&ssh).await?;
            Ok::<_, AppError>((ssh, profile))
        }
        .await;
        *self.progress.lock() = None;
        self.prompts.lock().clear();
        let (ssh, profile) = result?;

        let id = uuid::Uuid::new_v4().to_string();
        let target = format!("{}@{}:{}", connection.username, connection.host, connection.port);
        let name = if connection.name.is_empty() { connection.host.clone() } else { connection.name.clone() };
        let session = Arc::new(Session::new(id, (!connection.id.is_empty()).then(|| connection.id.clone()), name.clone(), target, ssh, profile));
        if !connection.id.is_empty() {
            let _ = store::touch_connection(&connection.id);
        }
        self.auto_unlock(&session, &connection, login_password).await;
        let monitor = Monitor::new();
        let live = Arc::new(Live { session: session.clone(), monitor: monitor.clone(), connection });
        self.sessions.write().push(live.clone());

        let weak = Arc::downgrade(self);
        let server = name.clone();
        monitor.start(session.clone(), self.settings.clone(), self.ctx.clone(), move |t: &Transition| {
            let Some(backend) = weak.upgrade() else { return };
            if !backend.settings.read().notify_alerts {
                return;
            }
            let text = format!("{server}: {} is {}", t.title, level_word(t.to));
            backend.notify(match t.to {
                Level::Critical => Notice::Error(text),
                Level::Warning => Notice::Warning(text),
                Level::Clear => Notice::Success(format!("{server}: {} is back to normal", t.title)),
            });
        });
        self.watch(live.clone());
        store::audit(&name, "session.connect", "", true, "");
        Ok(live)
    }

    /// Notices a dropped connection.
    fn watch(self: &Arc<Self>, live: Arc<Live>) {
        let weak = Arc::downgrade(self);
        crate::rt::rt().spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let Some(backend) = weak.upgrade() else { break };
                if backend.session(live.id()).is_none() {
                    break;
                }
                if live.session.ssh.is_closed().await {
                    backend.remove(live.id());
                    live.monitor.stop();
                    live.session.shutdown().await;
                    backend.notify(Notice::Warning(format!("The connection to {} was lost", live.name())));
                    break;
                }
            }
        });
    }

    fn remove(&self, id: &str) {
        self.sessions.write().retain(|l| l.session.id != id);
        self.ctx.request_repaint();
    }

    pub fn disconnect(&self, id: &str) {
        if let Some(live) = self.session(id) {
            self.remove(id);
            live.monitor.stop();
            crate::rt::rt().spawn(async move { live.session.shutdown().await });
        }
    }

    pub fn answer_prompt(&self, id: u64, answer: Option<Answer>) {
        let mut prompts = self.prompts.lock();
        if let Some(pos) = prompts.iter().position(|p| p.id == id) {
            if let Some(mut pending) = prompts.remove(pos) {
                if let Some(reply) = pending.reply.take() {
                    let _ = reply.send(answer);
                }
            }
        }
    }

    /// Checks a sudo password and, when it works, keeps it for this session.
    async fn try_sudo(session: &Session, password: Zeroizing<String>) -> AppResult<()> {
        let candidate = system::Privilege { kind: system::PrivilegeKind::SudoPassword, password: Some(password) };
        let output = system::run_elevated(session.ssh.as_ref(), &candidate, "id -u", Duration::from_secs(20)).await?;
        if output.stdout.trim() != "0" {
            return Err(AppError::PermissionDenied("sudo did not give root rights".into()));
        }
        *session.privilege.lock().await = candidate;
        Ok(())
    }

    /// For users whose sudo asks a password: uses the one saved for this server,
    /// or else the login password, which is the same on most servers.
    async fn auto_unlock(&self, session: &Session, connection: &Connection, login_password: Option<Zeroizing<String>>) {
        if session.privilege.lock().await.kind != system::PrivilegeKind::SudoPassword {
            return;
        }
        let saved = if connection.id.is_empty() { None } else { self.with_vault(|v| v.get(&store::secret_name(&connection.id, "sudo"))).ok().flatten() };
        if let Some(saved) = saved {
            match Self::try_sudo(session, saved).await {
                Ok(()) => return,
                Err(AppError::PermissionDenied(reason)) if reason.contains("not accepted") => {
                    let _ = self.save_secret(&connection.id, "sudo", None);
                    self.notify(Notice::Warning(format!("{}: the saved sudo password no longer works and was removed", session.name)));
                }
                Err(_) => {}
            }
        }
        if let Some(login) = login_password {
            if Self::try_sudo(session, login).await.is_ok() {
                return;
            }
        }
    }

    pub fn privilege_unlock(self: &Arc<Self>, live: &Arc<Live>, password: String, remember: bool) -> impl std::future::Future<Output = AppResult<()>> + Send + 'static {
        let session = live.session.clone();
        let connection_id = live.connection.id.clone();
        let backend = self.clone();
        async move {
            Self::try_sudo(&session, Zeroizing::new(password.clone())).await?;
            if remember && !connection_id.is_empty() {
                if let Err(e) = backend.save_secret(&connection_id, "sudo", Some(&password)) {
                    backend.notify(Notice::Warning(format!("Unlocked, but the password could not be saved: {e}")));
                }
            }
            Ok(())
        }
    }
}

pub fn level_word(level: Level) -> &'static str {
    match level {
        Level::Clear => "normal",
        Level::Warning => "in warning",
        Level::Critical => "critical",
    }
}

struct UiPrompter {
    backend: std::sync::Weak<Backend>,
}

#[async_trait]
impl Prompter for UiPrompter {
    async fn ask(&self, prompt: Prompt) -> Option<Answer> {
        let backend = self.backend.upgrade()?;
        let (tx, rx) = oneshot::channel();
        let id = backend.next_prompt.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        backend.prompts.lock().push_back(PendingPrompt { id, prompt, reply: Some(tx) });
        backend.ctx.request_repaint();
        drop(backend);
        rx.await.ok().flatten()
    }

    fn progress(&self, progress: Progress) {
        if let Some(backend) = self.backend.upgrade() {
            let text = match progress {
                Progress::Connecting { target } => format!("Connecting to {target}"),
                Progress::Authenticating { method } => format!("Signing in ({method})"),
                Progress::Banner { text } => text,
            };
            *backend.progress.lock() = Some(text);
            backend.ctx.request_repaint();
        }
    }
}
