//! The Update button, its dialog, and the first-start shortcut question.
//!
//! Checks run on a plain thread (one small request to the GitHub API) when
//! "Check for updates" is on: at start and then every few hours. Nothing is
//! downloaded until the user presses Update.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use egui::{Frame, Layout, Margin, RichText, Ui};
use parking_lot::Mutex;

use super::icons::Icon;
use super::theme::*;
use super::widgets::{self as w, Kind};
use crate::backend::Backend;
use crate::brand::APP_NAME;
use crate::shortcut::{self, Place};
use crate::update::{self, Release};

const RECHECK: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Default, PartialEq)]
pub enum Status {
    #[default]
    Idle,
    Checking,
    UpToDate,
    CheckFailed(String),
    Installing,
    InstallFailed(String),
}

#[derive(Default)]
struct Shared {
    status: Status,
    found: Option<Release>,
    checked_at: Option<Instant>,
    /// Set when the new version is in place and should be started.
    installed: Option<std::path::PathBuf>,
}

static SHARED: LazyLock<Mutex<Shared>> = LazyLock::new(Default::default);

/// Asks GitHub for the newest release, unless a check is already running.
pub fn check_now(ctx: &egui::Context) {
    {
        let mut s = SHARED.lock();
        if matches!(s.status, Status::Checking | Status::Installing) {
            return;
        }
        s.status = Status::Checking;
        s.checked_at = Some(Instant::now());
    }
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let result = update::check();
        let mut s = SHARED.lock();
        match result {
            Ok(found) => {
                s.status = if found.is_some() { Status::Idle } else { Status::UpToDate };
                s.found = found;
            }
            Err(e) => s.status = Status::CheckFailed(e),
        }
        drop(s);
        ctx.request_repaint();
    });
}

fn install(ctx: &egui::Context) {
    let file = {
        let mut s = SHARED.lock();
        let Some(file) = s.found.as_ref().and_then(|r| r.file.clone()) else { return };
        if s.status == Status::Installing {
            return;
        }
        s.status = Status::Installing;
        file
    };
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let result = update::install(&file);
        let mut s = SHARED.lock();
        match result {
            Ok(exe) => s.installed = Some(exe),
            Err(e) => s.status = Status::InstallFailed(e),
        }
        drop(s);
        ctx.request_repaint();
    });
}

/// One line for Settings: what the last check found.
pub fn status_text() -> (String, egui::Color32) {
    let s = SHARED.lock();
    match (&s.status, &s.found) {
        (Status::Checking, _) => ("Checking…".into(), TEXT_3),
        (Status::Installing, _) => ("Installing the update…".into(), TEXT_3),
        (Status::CheckFailed(e), _) | (Status::InstallFailed(e), _) => (e.clone(), DANGER),
        (_, Some(r)) => (format!("Version {} is available.", r.version), ACCENT_HOVER),
        (Status::UpToDate, None) => ("You have the newest version.".into(), OK),
        _ => (String::new(), TEXT_3),
    }
}

pub fn is_checking() -> bool {
    SHARED.lock().status == Status::Checking
}

#[derive(Default)]
pub struct Updates {
    dialog: bool,
    started: bool,
    welcome: Option<[bool; 2]>,
}

impl Updates {
    /// Starts the periodic check and, after an install, the new version.
    pub fn tick(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) {
        let (enabled, asked) = {
            let s = backend.settings.read();
            (s.check_updates, s.shortcut_asked)
        };
        if !self.started {
            self.started = true;
            // Only ask about shortcuts for a real install, not a build folder.
            if !asked && shortcut::SUPPORTED && !cfg!(debug_assertions) && !shortcut::exists(Place::Desktop) {
                self.welcome = Some([true, !shortcut::exists(Place::Menu)]);
            }
        }
        let due = SHARED.lock().checked_at.is_none_or(|t| t.elapsed() > RECHECK);
        if enabled && due {
            check_now(ctx);
        }
        if enabled {
            ctx.request_repaint_after(Duration::from_secs(15 * 60));
        }
        let installed = SHARED.lock().installed.take();
        if let Some(exe) = installed {
            match update::restart(&exe) {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => SHARED.lock().status = Status::InstallFailed(e),
            }
        }
    }

    /// The Update button in the top bar, shown only when there is one.
    pub fn top_button(&mut self, ui: &mut Ui) {
        let version = SHARED.lock().found.as_ref().map(|r| r.version.clone());
        let Some(version) = version else { return };
        let r = w::button(ui, Kind::Primary, Some(Icon::Download), "Update");
        if r.on_hover_text(format!("Version {version} is available")).clicked() {
            self.dialog = true;
        }
    }

    pub fn ui(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) {
        self.update_dialog(ctx, backend);
        self.welcome_dialog(ctx, backend);
    }

    fn update_dialog(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) {
        if !self.dialog {
            return;
        }
        let (release, status) = {
            let s = SHARED.lock();
            (s.found.clone(), s.status.clone())
        };
        let Some(release) = release else {
            self.dialog = false;
            return;
        };
        let busy = status == Status::Installing;
        let connected = backend.sessions.read().len();
        let modal = egui::Modal::new(egui::Id::unique("update")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(20))).show(ctx, |ui| {
            ui.set_width(400.0);
            w::title(ui, &format!("Update to version {}", release.version));
            ui.add_space(4.0);
            w::muted(ui, &format!("You have version {}.", crate::brand::VERSION));
            ui.add_space(12.0);
            if release.file.is_some() {
                let mut text = format!("{APP_NAME} downloads the new version from GitHub, checks it against the checksum GitHub lists, replaces this version and restarts.");
                if connected > 0 {
                    text.push_str(&format!(" Your {} open connection{} will close.", connected, if connected == 1 { "" } else { "s" }));
                }
                ui.add(egui::Label::new(RichText::new(text).color(TEXT_2)).wrap());
            } else {
                ui.add(egui::Label::new(RichText::new("This release has no download for your system that can be checked, so it can't be installed from here.").color(TEXT_2)).wrap());
            }
            if let Status::InstallFailed(e) = &status {
                ui.add_space(10.0);
                w::error_box(ui, e);
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.hyperlink_to(RichText::new("Release notes").color(ACCENT_HOVER), update::RELEASES_PAGE);
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if release.file.is_some() && w::button_enabled(ui, Kind::Primary, Some(Icon::Download), if busy { "Downloading…" } else { "Update now" }, !busy).clicked() {
                        install(ctx);
                    }
                    if !busy && w::button(ui, Kind::Ghost, None, "Later").clicked() {
                        self.dialog = false;
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            });
        });
        if modal.should_close() && !busy {
            self.dialog = false;
        }
    }

    fn welcome_dialog(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) {
        let Some(picked) = self.welcome.as_mut() else { return };
        let mut done = false;
        egui::Modal::new(egui::Id::unique("welcome-shortcut")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(20))).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(36.0, 36.0), egui::Sense::hover());
                super::icons::logo(ui.painter(), rect);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    w::title(ui, &format!("Welcome to {APP_NAME}"));
                    w::muted(ui, "Add a shortcut so it's easy to open next time?");
                });
            });
            ui.add_space(14.0);
            for (i, place) in shortcut::PLACES.into_iter().enumerate() {
                ui.checkbox(&mut picked[i], RichText::new(place.label()).color(TEXT));
            }
            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if w::button_enabled(ui, Kind::Primary, None, "Add shortcut", picked.iter().any(|p| *p)).clicked() {
                    let mut errors = Vec::new();
                    for (i, place) in shortcut::PLACES.into_iter().enumerate() {
                        if picked[i] {
                            if let Err(e) = shortcut::add(place) {
                                errors.push(e);
                            }
                        }
                    }
                    match errors.first() {
                        Some(e) => backend.notify(crate::backend::Notice::Error(e.clone())),
                        None => backend.notify(crate::backend::Notice::Success("Shortcut added".into())),
                    }
                    done = true;
                }
                if w::button(ui, Kind::Ghost, None, "Not now").clicked() {
                    done = true;
                }
            });
        });
        if done {
            self.welcome = None;
            let mut s = backend.settings.write();
            s.shortcut_asked = true;
            s.save();
        }
    }
}

/// Whether each place has a shortcut to this program. Reading shortcuts is
/// slow on Windows, so the answer is kept for a few seconds.
static SHORTCUT_CACHE: Mutex<Option<(Instant, [bool; 2])>> = Mutex::new(None);

fn shortcuts_present() -> [bool; 2] {
    let mut cache = SHORTCUT_CACHE.lock();
    match *cache {
        Some((at, value)) if at.elapsed() < Duration::from_secs(3) => value,
        _ => {
            let value = shortcut::PLACES.map(shortcut::exists);
            *cache = Some((Instant::now(), value));
            value
        }
    }
}

fn forget_shortcuts() {
    *SHORTCUT_CACHE.lock() = None;
}

/// The shortcut rows in Settings › General.
pub fn shortcut_rows(ui: &mut Ui, backend: &Arc<Backend>) {
    if !shortcut::SUPPORTED {
        return;
    }
    let present = shortcuts_present();
    for (i, place) in shortcut::PLACES.into_iter().enumerate() {
        let label = format!("{} shortcut", place.label());
        w::setting_row(ui, &label, "", |ui| {
            if present[i] {
                if w::button(ui, Kind::Secondary, None, "Remove").clicked() {
                    shortcut::remove(place);
                    forget_shortcuts();
                }
            } else if w::button(ui, Kind::Secondary, Some(Icon::Plus), "Add").clicked() {
                match shortcut::add(place) {
                    Ok(()) => backend.notify(crate::backend::Notice::Success("Shortcut added".into())),
                    Err(e) => backend.notify(crate::backend::Notice::Error(e)),
                }
                forget_shortcuts();
            }
        });
    }
}
