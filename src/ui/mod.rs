//! The native interface.

pub mod app;
pub mod editor;
pub mod files;
pub mod fmt;
pub mod home;
pub mod icons;
pub mod logs;
pub mod overview;
pub mod palette;
pub mod processes;
pub mod prompts;
pub mod security;
pub mod services;
pub mod settings_view;
pub mod terminal;
pub mod theme;
pub mod tunnels;
pub mod updates;
pub mod widgets;

use std::sync::Arc;

use crate::backend::{Backend, Live, Notice};
use icons::Icon;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Panel {
    Overview,
    Terminal,
    Files,
    Editor,
    Processes,
    Services,
    Logs,
    Security,
    Tunnels,
}

impl Panel {
    pub const ALL: [Panel; 9] = [Panel::Overview, Panel::Terminal, Panel::Files, Panel::Editor, Panel::Processes, Panel::Services, Panel::Logs, Panel::Security, Panel::Tunnels];

    pub fn label(self) -> &'static str {
        match self {
            Panel::Overview => "Overview",
            Panel::Terminal => "Terminal",
            Panel::Files => "Files",
            Panel::Editor => "Editor",
            Panel::Processes => "Processes",
            Panel::Services => "Services",
            Panel::Logs => "Logs",
            Panel::Security => "Security",
            Panel::Tunnels => "Tunnels",
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Panel::Overview => Icon::Activity,
            Panel::Terminal => Icon::Terminal,
            Panel::Files => Icon::Folder,
            Panel::Editor => Icon::Code,
            Panel::Processes => Icon::Cpu,
            Panel::Services => Icon::Layers,
            Panel::Logs => Icon::Logs,
            Panel::Security => Icon::Shield,
            Panel::Tunnels => Icon::Link,
        }
    }
}

/// Something a panel asks the shell to do.
pub enum Action {
    Notice(Notice),
    OpenFile(String),
    Show(Panel),
    TerminalAt(String),
    LogsFor(String),
    UnlockPrivilege,
}

/// What every panel gets each frame.
pub struct Ctx<'a> {
    pub backend: &'a Arc<Backend>,
    pub live: &'a Arc<Live>,
    pub actions: &'a mut Vec<Action>,
    pub visible: bool,
}

impl Ctx<'_> {
    pub fn error(&mut self, text: impl Into<String>) {
        self.actions.push(Action::Notice(Notice::Error(text.into())));
    }
    pub fn success(&mut self, text: impl Into<String>) {
        self.actions.push(Action::Notice(Notice::Success(text.into())));
    }
    pub fn info(&mut self, text: impl Into<String>) {
        self.actions.push(Action::Notice(Notice::Info(text.into())));
    }
    pub fn settings(&self) -> crate::settings::Settings {
        self.backend.settings.read().clone()
    }
}
