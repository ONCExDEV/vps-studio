//! A live connection and everything that hangs off it: terminals, the SFTP
//! channel, tunnels and what we learned about the server.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use tokio::sync::{mpsc, Mutex, RwLock};

use crate::error::{AppError, AppResult};
use crate::files::{self, Names};
use crate::ssh::SshConnection;
use crate::system::profile::SystemProfile;
use crate::system::{overview, processes, Privilege};

pub enum TerminalInput {
    Data(Vec<u8>),
    Resize(u32, u32),
    Close,
}

#[derive(Clone, Debug)]
pub struct TunnelInfo {
    pub id: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub connections: u32,
    pub active: u32,
    pub last_error: Option<String>,
}

pub struct Tunnel {
    pub info: TunnelInfo,
    pub task: tokio::task::JoinHandle<()>,
}

pub struct Session {
    pub id: String,
    pub connection_id: Option<String>,
    pub name: String,
    pub target: String,
    pub ssh: Arc<SshConnection>,
    pub profile: RwLock<SystemProfile>,
    pub privilege: Mutex<Privilege>,
    sftp: Mutex<Option<Arc<russh_sftp::client::SftpSession>>>,
    names: Mutex<Option<Names>>,
    pub terminals: Mutex<HashMap<String, mpsc::UnboundedSender<TerminalInput>>>,
    pub streams: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    pub tunnels: Mutex<HashMap<String, Tunnel>>,
    pub overview_sample: Mutex<Option<overview::Sample>>,
    pub process_sample: Mutex<Option<processes::Sample>>,
    pub connected_at: u64,
}

impl Session {
    pub fn new(id: String, connection_id: Option<String>, name: String, target: String, ssh: SshConnection, profile: SystemProfile) -> Self {
        let privilege = Privilege { kind: profile.privilege, password: None };
        Session {
            id,
            connection_id,
            name,
            target,
            ssh: Arc::new(ssh),
            profile: RwLock::new(profile),
            privilege: Mutex::new(privilege),
            sftp: Mutex::new(None),
            names: Mutex::new(None),
            terminals: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            tunnels: Mutex::new(HashMap::new()),
            overview_sample: Mutex::new(None),
            process_sample: Mutex::new(None),
            connected_at: crate::store::now_ms(),
        }
    }

    /// The shared SFTP channel, opened on first use.
    pub async fn sftp(&self) -> AppResult<Arc<russh_sftp::client::SftpSession>> {
        let mut slot = self.sftp.lock().await;
        if let Some(existing) = slot.as_ref() {
            return Ok(existing.clone());
        }
        let opened = Arc::new(files::open(&self.ssh).await?);
        *slot = Some(opened.clone());
        Ok(opened)
    }

    /// Drops the SFTP channel after it failed, so the next call opens a new one.
    pub async fn reset_sftp(&self) {
        *self.sftp.lock().await = None;
    }

    pub async fn names(&self) -> Names {
        let mut slot = self.names.lock().await;
        if let Some(names) = slot.as_ref() {
            return names.clone();
        }
        let loaded = match self.sftp().await {
            Ok(sftp) => files::load_names(&sftp).await,
            Err(_) => Names::default(),
        };
        *slot = Some(loaded.clone());
        loaded
    }

    pub async fn home(&self) -> String {
        self.profile.read().await.home.clone()
    }

    /// Opens an interactive shell. Output is handed to `output` in batches.
    pub async fn open_terminal(
        self: &Arc<Self>,
        cols: u32,
        rows: u32,
        output: impl Fn(Vec<u8>) + Send + Sync + 'static,
        on_exit: impl FnOnce() + Send + 'static,
    ) -> AppResult<(String, mpsc::UnboundedSender<TerminalInput>)> {
        let channel = self.ssh.open_session().await?;
        channel.request_pty(true, "xterm-256color", cols.max(10), rows.max(4), 0, 0, &[]).await?;
        channel.request_shell(true).await?;
        let id = uuid::Uuid::new_v4().to_string();
        let (sender, mut receiver) = mpsc::unbounded_channel::<TerminalInput>();
        self.terminals.lock().await.insert(id.clone(), sender.clone());

        let (mut read, write) = channel.split();
        let session = self.clone();
        let terminal_id = id.clone();
        tokio::spawn(async move {
            let mut pending: Vec<u8> = Vec::with_capacity(64 * 1024);
            let flush = |pending: &mut Vec<u8>| {
                if !pending.is_empty() {
                    output(std::mem::take(pending));
                }
            };
            loop {
                // Collect output for a few milliseconds so a burst becomes a
                // handful of frames instead of thousands.
                let wait = if pending.is_empty() { Duration::from_secs(3600) } else { Duration::from_millis(4) };
                tokio::select! {
                    message = read.wait() => match message {
                        Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                            pending.extend_from_slice(&data);
                            if pending.len() > 256 * 1024 {
                                flush(&mut pending);
                            }
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                        Some(_) => {}
                    },
                    input = receiver.recv() => match input {
                        Some(TerminalInput::Data(bytes)) => {
                            if write.data_bytes(bytes).await.is_err() {
                                break;
                            }
                        }
                        Some(TerminalInput::Resize(cols, rows)) => {
                            let _ = write.window_change(cols, rows, 0, 0).await;
                        }
                        Some(TerminalInput::Close) | None => {
                            let _ = write.close().await;
                            break;
                        }
                    },
                    _ = tokio::time::sleep(wait) => flush(&mut pending),
                }
            }
            flush(&mut pending);
            session.terminals.lock().await.remove(&terminal_id);
            on_exit();
        });
        Ok((id, sender))
    }

    /// Runs a script and streams its output line by line until stopped.
    pub async fn stream_lines(self: &Arc<Self>, script: String, on_line: impl Fn(String) + Send + 'static) -> AppResult<String> {
        let privilege = self.privilege.lock().await.clone();
        let (command, stdin) = crate::system::best_command(&privilege, &script);
        let mut channel = crate::ssh::OpenChannel(Some(self.ssh.open_session().await?));
        channel.exec(true, command.as_bytes().to_vec()).await?;
        channel.data(&stdin[..]).await?;
        channel.eof().await?;
        let id = uuid::Uuid::new_v4().to_string();
        let task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        buffer.extend_from_slice(&data);
                        while let Some(newline) = buffer.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = buffer.drain(..=newline).collect();
                            on_line(String::from_utf8_lossy(&line).trim_end().to_owned());
                        }
                    }
                    ChannelMsg::Close | ChannelMsg::Eof => break,
                    _ => {}
                }
            }
            // Stopped or ended: either way the channel closes when it is dropped.
            drop(channel);
        });
        self.streams.lock().await.insert(id.clone(), task);
        Ok(id)
    }

    pub async fn stop_stream(&self, id: &str) {
        if let Some(task) = self.streams.lock().await.remove(id) {
            task.abort();
        }
    }

    /// Forwards 127.0.0.1:`local_port` to `remote_host:remote_port` as seen from the server.
    pub async fn open_tunnel(self: &Arc<Self>, local_port: u16, remote_host: String, remote_port: u16) -> AppResult<TunnelInfo> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| AppError::msg(format!("Port {local_port} on this computer is not available: {e}")))?;
        let actual = listener.local_addr().map(|a| a.port()).unwrap_or(local_port);
        let id = uuid::Uuid::new_v4().to_string();
        let info = TunnelInfo { id: id.clone(), local_port: actual, remote_host: remote_host.clone(), remote_port, connections: 0, active: 0, last_error: None };
        let ssh = self.ssh.clone();
        let session = self.clone();
        let tunnel_id = id.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { break };
                let ssh = ssh.clone();
                let host = remote_host.clone();
                session.update_tunnel(&tunnel_id, |t| t.connections += 1).await;
                let session = session.clone();
                let tunnel_id = tunnel_id.clone();
                tokio::spawn(async move {
                    match ssh.open_direct_tcpip(&host, remote_port).await {
                        Ok(channel) => {
                            session
                                .update_tunnel(&tunnel_id, |t| {
                                    t.active += 1;
                                    t.last_error = None;
                                })
                                .await;
                            let mut stream = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                            session.update_tunnel(&tunnel_id, |t| t.active = t.active.saturating_sub(1)).await;
                        }
                        Err(error) => session.update_tunnel(&tunnel_id, |t| t.last_error = Some(error.to_string())).await,
                    }
                });
            }
        });
        self.tunnels.lock().await.insert(id, Tunnel { info: info.clone(), task });
        Ok(info)
    }

    async fn update_tunnel(&self, id: &str, change: impl FnOnce(&mut TunnelInfo)) {
        if let Some(tunnel) = self.tunnels.lock().await.get_mut(id) {
            change(&mut tunnel.info);
        }
    }

    pub async fn tunnels(&self) -> Vec<TunnelInfo> {
        self.tunnels.lock().await.values().map(|t| t.info.clone()).collect()
    }

    pub async fn close_tunnel(&self, id: &str) -> bool {
        match self.tunnels.lock().await.remove(id) {
            Some(tunnel) => {
                tunnel.task.abort();
                true
            }
            None => false,
        }
    }

    pub async fn shutdown(&self) {
        for (_, sender) in self.terminals.lock().await.drain() {
            let _ = sender.send(TerminalInput::Close);
        }
        for (_, task) in self.streams.lock().await.drain() {
            task.abort();
        }
        for (_, tunnel) in self.tunnels.lock().await.drain() {
            tunnel.task.abort();
        }
        self.privilege.lock().await.password = None;
        self.ssh.disconnect().await;
    }
}
