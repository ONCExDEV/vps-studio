//! The file browser over SFTP: navigate, open, upload (also by drag and drop),
//! download, rename, permissions, delete, folder sizes.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use egui::{vec2, Align, Align2, Frame, Id, Key, Layout, Margin, Modifiers, Pos2, Rect, RichText, ScrollArea, Sense, Ui};

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Kind};
use super::{fmt, Action, Ctx};
use crate::backend::Live;
use crate::error::{AppError, AppResult};
use crate::files::{self, Entry, FolderSize, Listing, SizeCache, Sizes, Transfer};
use crate::rt::{take, Task};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortBy {
    Name,
    Size,
    Modified,
}

enum Dialog {
    NewFolder(String),
    NewFile(String),
    Rename(Entry, String),
    Chmod(Entry, String),
    Delete(Vec<Entry>),
}

struct TransferRow {
    name: String,
    upload: bool,
    progress: Arc<Transfer>,
    task: Task<AppResult<String>>,
    started: Instant,
    result: Option<Result<String, String>>,
    finished: Option<Instant>,
}

/// What the visible rows depend on; they are only rebuilt when this changes.
#[derive(PartialEq)]
struct RowKey {
    revision: u64,
    filter: String,
    sort: SortBy,
    descending: bool,
    hidden: bool,
}

/// A measurement of folder sizes that is still running.
struct Measuring {
    root: String,
    started: Instant,
    task: Task<AppResult<Sizes>>,
}

/// The line under the toolbar once folder sizes are known.
struct Measured {
    root: String,
    total: u64,
    incomplete: bool,
}

pub struct View {
    path: String,
    listing: Option<Listing>,
    loading: Option<Task<AppResult<Listing>>>,
    error: Option<String>,
    history: Vec<String>,
    selected: HashSet<String>,
    last_clicked: Option<usize>,
    sort: SortBy,
    descending: bool,
    filter: String,
    editing_path: Option<String>,
    dialog: Option<Dialog>,
    op: Option<Task<AppResult<String>>>,
    /// Paths being deleted with their size, to correct the folder sizes after.
    deleting: Vec<(String, u64)>,
    measuring: Option<Measuring>,
    measured: Option<Measured>,
    folder_sizes: SizeCache,
    /// Goes up when the listing or the folder sizes change.
    revision: u64,
    row_key: Option<RowKey>,
    rows: Arc<Vec<Entry>>,
    transfers: Vec<TransferRow>,
    started: bool,
}

impl View {
    pub fn new(start: String) -> Self {
        View {
            path: start,
            listing: None,
            loading: None,
            error: None,
            history: Vec::new(),
            selected: HashSet::new(),
            last_clicked: None,
            sort: SortBy::Name,
            descending: false,
            filter: String::new(),
            editing_path: None,
            dialog: None,
            op: None,
            deleting: Vec::new(),
            measuring: None,
            measured: None,
            folder_sizes: SizeCache::default(),
            revision: 0,
            row_key: None,
            rows: Arc::default(),
            transfers: Vec::new(),
            started: false,
        }
    }

    fn load(&mut self, ctx: &egui::Context, live: &Arc<Live>, path: String) {
        let live = live.clone();
        self.loading = Some(Task::spawn(ctx, async move {
            let names = live.session.names().await;
            let home = live.session.home().await;
            let result = async {
                let sftp = live.session.sftp().await?;
                files::list(&sftp, &path, &home, &names).await
            }
            .await;
            if let Err(AppError::SessionClosed) | Err(AppError::Timeout(_)) = &result {
                live.session.reset_sftp().await;
            }
            result
        }));
    }

    fn navigate(&mut self, ctx: &egui::Context, live: &Arc<Live>, path: String) {
        if let Some(current) = &self.listing {
            if current.path != path {
                self.history.push(current.path.clone());
            }
        }
        self.filter.clear();
        self.selected.clear();
        self.last_clicked = None;
        self.load(ctx, live, path);
    }

    fn refresh(&mut self, ctx: &egui::Context, live: &Arc<Live>) {
        let path = self.listing.as_ref().map(|l| l.path.clone()).unwrap_or_else(|| self.path.clone());
        self.load(ctx, live, path);
    }

    fn current_dir(&self) -> String {
        self.listing.as_ref().map(|l| l.path.clone()).unwrap_or_else(|| self.path.clone())
    }

    fn run_op(&mut self, ctx: &egui::Context, live: &Arc<Live>, label: &'static str, f: impl FnOnce(Arc<Live>) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<()>> + Send>> + Send + 'static) {
        let live = live.clone();
        self.op = Some(Task::spawn(ctx, async move {
            let fut = f(live.clone());
            fut.await.map(|_| label.to_owned())
        }));
    }

    pub fn background(&mut self, cx: &mut Ctx) {
        if let Some(result) = take(&mut self.loading) {
            match result {
                Ok(listing) => {
                    self.path = listing.path.clone();
                    self.listing = Some(listing);
                    self.error = None;
                    self.revision += 1;
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        for t in &mut self.transfers {
            if t.result.is_none() {
                if let Some(r) = t.task.poll() {
                    t.result = Some(r.map_err(|e| e.to_string()));
                    t.finished = Some(Instant::now());
                    match &t.result {
                        Some(Ok(dest)) => cx.success(if t.upload { format!("Uploaded {}", t.name) } else { format!("Downloaded {} to {dest}", t.name) }),
                        Some(Err(e)) if e.contains("cancelled") => {}
                        Some(Err(e)) => cx.error(format!("{}: {e}", t.name)),
                        None => {}
                    }
                }
            }
        }
        self.transfers.retain(|t| t.finished.map(|f| f.elapsed().as_secs() < 6).unwrap_or(true));
    }

    fn upload(&mut self, ctx: &egui::Context, live: &Arc<Live>, paths: Vec<PathBuf>) {
        let dir = self.current_dir();
        for local in paths {
            let name = local.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let entries = match files::local_files(&local) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let total: u64 = entries.iter().map(|(p, _)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).sum();
            let progress = files::new_transfer(total);
            let live2 = live.clone();
            let p2 = progress.clone();
            let dir2 = dir.clone();
            let task = Task::spawn(ctx, async move {
                let sftp = live2.session.sftp().await?;
                for (path, rel) in entries {
                    let remote = files::join(&dir2, &rel);
                    if let Some(parent) = files::parent(&remote) {
                        files::ensure_remote_dirs(&sftp, &parent).await;
                    }
                    files::upload_file(&sftp, &path, &remote, &p2, |_| {}).await?;
                }
                crate::store::audit(live2.name(), "file.upload", &dir2, true, "");
                Ok(dir2)
            });
            self.transfers.push(TransferRow { name, upload: true, progress, task, started: Instant::now(), result: None, finished: None });
        }
    }

    fn download(&mut self, ctx: &egui::Context, live: &Arc<Live>, entries: Vec<Entry>) {
        let folder = if entries.len() == 1 && entries[0].kind != "dir" {
            rfd::FileDialog::new().set_file_name(&entries[0].name).save_file().map(|p| (p, true))
        } else {
            rfd::FileDialog::new().pick_folder().map(|p| (p, false))
        };
        let Some((target, single)) = folder else { return };
        for entry in entries {
            let progress = files::new_transfer(if entry.kind == "dir" { 0 } else { entry.size });
            let p2 = progress.clone();
            let live2 = live.clone();
            let target = target.clone();
            let name = entry.name.clone();
            let task = Task::spawn(ctx, async move {
                let sftp = live2.session.sftp().await?;
                if single {
                    files::download_file(&sftp, &entry.path, &target, &p2, |_| {}).await?;
                    return Ok(target.display().to_string());
                }
                let base = files::parent(&entry.path).unwrap_or_else(|| "/".into());
                let list = files::remote_files(&sftp, &entry.path, &base).await?;
                p2.total.store(list.iter().map(|(_, _, size)| size).sum(), Ordering::Relaxed);
                for (remote, rel, _) in list {
                    let local = target.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                    files::download_file(&sftp, &remote, &files::free_local_name(&local), &p2, |_| {}).await?;
                }
                Ok(target.display().to_string())
            });
            self.transfers.push(TransferRow { name, upload: false, progress, task, started: Instant::now(), result: None, finished: None });
        }
    }

    /// The rows to show: filtered and sorted, kept until something changes.
    fn rows(&mut self, hidden: bool) -> Arc<Vec<Entry>> {
        let key = RowKey { revision: self.revision, filter: self.filter.clone(), sort: self.sort, descending: self.descending, hidden };
        if self.row_key.as_ref() != Some(&key) {
            self.rows = Arc::new(self.sorted_entries(hidden));
            self.row_key = Some(key);
        }
        self.rows.clone()
    }

    fn size_of(&self, entry: &Entry) -> u64 {
        match self.folder_sizes.get(&entry.path) {
            Some(FolderSize::Bytes(bytes)) if entry.kind == "dir" => bytes,
            // A link to a folder takes no space itself.
            _ if entry.kind == "dir" || entry.target_kind.as_deref() == Some("dir") => 0,
            _ => entry.size,
        }
    }

    /// Measures a folder and everything in it. With "/" that is every disk.
    fn measure(&mut self, ctx: &egui::Context, live: &Arc<Live>, root: String) {
        if let Some(running) = self.measuring.take() {
            running.task.abort();
        }
        let live = live.clone();
        let path = root.clone();
        let task = Task::spawn(ctx, async move {
            let privilege = live.session.privilege.lock().await.clone();
            files::sizes(live.session.ssh.as_ref(), &privilege, &path).await
        });
        self.measured = None;
        self.measuring = Some(Measuring { root, started: Instant::now(), task });
    }

    /// One slim line: busy measuring, or the result.
    fn size_line(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let mut cancel = false;
        let mut close = false;
        let mut everything = false;
        if self.measuring.is_none() && self.measured.is_none() {
            return;
        }
        let place = |root: &str| if root == "/" { "the whole server".to_owned() } else { root.to_owned() };
        Frame::new().fill(SURFACE_2).inner_margin(Margin::symmetric(16, 5)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_min_height(26.0);
                if let Some(m) = &self.measuring {
                    ui.add(egui::Spinner::new().size(14.0).color(ACCENT_HOVER));
                    ui.label(RichText::new(format!("Measuring {}…", place(&m.root))).color(TEXT_2));
                    ui.label(RichText::new(format!("{} s", m.started.elapsed().as_secs())).size(12.0).color(TEXT_3));
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        cancel = w::button(ui, Kind::Ghost, None, "Cancel").clicked();
                    });
                } else if let Some(m) = &self.measured {
                    icons::show(ui, Icon::Disk, 14.0, ACCENT_HOVER);
                    let name = if m.root == "/" { "Whole server" } else { &m.root };
                    ui.label(RichText::new(format!("{name}: {}", fmt::bytes(m.total as f64))).color(TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        close = w::icon_button(ui, Icon::X, "Hide this line").clicked();
                        if m.root != "/" {
                            everything = w::button(ui, Kind::Ghost, None, "Measure the whole server").clicked();
                        }
                        if self.sort != SortBy::Size && w::button(ui, Kind::Ghost, None, "Biggest first").clicked() {
                            self.sort = SortBy::Size;
                            self.descending = true;
                        }
                        if m.incomplete {
                            let can_unlock = cx.live.session.privilege.try_lock().map(|p| p.status().can_unlock).unwrap_or(false);
                            if can_unlock && w::button(ui, Kind::Ghost, Some(Icon::Unlock), "Unlock admin").clicked() {
                                cx.actions.push(Action::UnlockPrivilege);
                            }
                            ui.add(egui::Label::new(RichText::new("Some folders are private to other users, so the real size is larger.").size(12.0).color(WARN)).truncate());
                        }
                    });
                }
            });
        });
        if cancel {
            if let Some(m) = self.measuring.take() {
                m.task.abort();
            }
        }
        if close {
            self.measured = None;
        }
        if everything {
            let (ctx, live) = (ui.ctx().clone(), cx.live.clone());
            self.measure(&ctx, &live, "/".into());
        }
    }

    fn sorted_entries(&self, hidden: bool) -> Vec<Entry> {
        let Some(listing) = &self.listing else { return Vec::new() };
        let needle = self.filter.to_lowercase();
        let shown = |e: &&Entry| if needle.is_empty() { hidden || !e.name.starts_with('.') } else { e.name.to_lowercase().contains(&needle) };
        let mut list: Vec<Entry> = listing.entries.iter().filter(shown).cloned().collect();
        let is_dir = |e: &Entry| e.kind == "dir" || e.target_kind.as_deref() == Some("dir");
        list.sort_by(|a, b| {
            let dirs = is_dir(b).cmp(&is_dir(a));
            let ord = match self.sort {
                SortBy::Name => files::natural_cmp(&a.name, &b.name),
                SortBy::Size => self.size_of(a).cmp(&self.size_of(b)),
                SortBy::Modified => a.modified.cmp(&b.modified),
            };
            dirs.then(if self.descending { ord.reverse() } else { ord })
        });
        list
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let ctx = ui.ctx().clone();
        let live = cx.live.clone();
        let settings = cx.settings();
        if !self.started {
            self.started = true;
            let p = self.path.clone();
            self.load(&ctx, &live, p);
        }
        self.background(cx);
        if let Some(result) = take(&mut self.op) {
            let deleted = std::mem::take(&mut self.deleting);
            match result {
                Ok(msg) => {
                    for (path, size) in deleted {
                        self.folder_sizes.removed(&path, size);
                    }
                    if !msg.is_empty() {
                        cx.success(msg);
                    }
                }
                Err(e) => cx.error(e.to_string()),
            }
            self.refresh(&ctx, &live);
        }
        if let Some(result) = self.measuring.as_ref().and_then(|m| m.task.poll()) {
            self.measuring = None;
            match result {
                Ok(sizes) => {
                    self.measured = Some(Measured { root: sizes.root.clone(), total: sizes.folders.get(&sizes.root).copied().unwrap_or(0), incomplete: sizes.incomplete });
                    self.folder_sizes.add(sizes);
                    self.revision += 1;
                }
                Err(e) => cx.error(e.to_string()),
            }
        }

        // Drag and drop from the desktop.
        let dropped: Vec<PathBuf> = ui.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect());
        if !dropped.is_empty() {
            self.upload(&ctx, &live, dropped);
        }
        let hovering_files = ui.input(|i| !i.raw.hovered_files.is_empty());

        // Toolbar
        Frame::new().fill(SURFACE_1).inner_margin(Margin { left: 16, right: 16, top: 12, bottom: 10 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if w::icon_button(ui, Icon::ChevronLeft, "Back").clicked() {
                    if let Some(prev) = self.history.pop() {
                        self.load(&ctx, &live, prev);
                    }
                }
                if w::icon_button(ui, Icon::ArrowUp, "Up one folder (Backspace)").clicked() {
                    if let Some(parent) = self.listing.as_ref().and_then(|l| l.parent.clone()) {
                        self.navigate(&ctx, &live, parent);
                    }
                }
                if w::icon_button(ui, Icon::Home, "Home folder").clicked() {
                    self.navigate(&ctx, &live, "~".into());
                }
                ui.add_space(6.0);
                // Breadcrumb or editable path.
                let path_width = (ui.available_width() - 512.0).max(160.0);
                if let Some(text) = &mut self.editing_path {
                    let r = w::input(ui, text, "/path/to/folder", path_width);
                    if w::submitted(ui, &r) {
                        let target = text.trim().to_owned();
                        self.editing_path = None;
                        if !target.is_empty() {
                            self.navigate(&ctx, &live, target);
                        }
                    } else if r.lost_focus() || ui.input(|i| i.key_pressed(Key::Escape)) {
                        self.editing_path = None;
                    } else if !r.has_focus() {
                        r.request_focus();
                    }
                } else {
                    let (rect, bg) = ui.allocate_exact_size(vec2(path_width, 30.0), Sense::click());
                    ui.painter().rect(rect, R_SM, BG, egui::Stroke::new(1.0, BORDER), egui::StrokeKind::Inside);
                    let current = self.current_dir();
                    let mut x = rect.left() + 8.0;
                    let mut acc = String::new();
                    let parts: Vec<&str> = current.split('/').filter(|p| !p.is_empty()).collect();
                    let mut crumbs: Vec<(String, String)> = vec![("/".into(), "/".into())];
                    for p in &parts {
                        acc = format!("{acc}/{p}");
                        crumbs.push(((*p).to_owned(), acc.clone()));
                    }
                    // Keep the tail visible when the path is long.
                    let widths: Vec<f32> = crumbs.iter().map(|(n, _)| ui.painter().layout_no_wrap(n.clone(), body(13.0), TEXT).size().x + 18.0).collect();
                    let mut start = 0;
                    while start < crumbs.len() - 1 && widths[start..].iter().sum::<f32>() > rect.width() - 30.0 {
                        start += 1;
                    }
                    if start > 0 {
                        ui.painter().text(Pos2::new(x, rect.center().y), Align2::LEFT_CENTER, "…", body(13.0), TEXT_3);
                        x += 16.0;
                    }
                    let mut clicked_crumb = None;
                    for (i, (name, full)) in crumbs.iter().enumerate().skip(start) {
                        let g = ui.painter().layout_no_wrap(name.clone(), body(13.0), TEXT);
                        let r = Rect::from_min_size(Pos2::new(x - 3.0, rect.top() + 4.0), vec2(g.size().x + 6.0, 22.0));
                        let resp = ui.interact(r, Id::unique(("crumb", i, full)), Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(r, 4.0, SURFACE_3);
                        }
                        let last = i == crumbs.len() - 1;
                        ui.painter().galley(Pos2::new(x, rect.center().y - g.size().y / 2.0), g.clone(), if last { TEXT } else { TEXT_2 });
                        if resp.clicked() {
                            clicked_crumb = Some(full.clone());
                        }
                        x += g.size().x + 4.0;
                        if !last && i > 0 {
                            icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(x + 5.0, rect.center().y), vec2(11.0, 11.0)), Icon::ChevronRight, TEXT_4);
                            x += 14.0;
                        } else if i == 0 && !last {
                            x += 2.0;
                        }
                    }
                    if let Some(p) = clicked_crumb {
                        self.navigate(&ctx, &live, p);
                    } else if bg.clicked() {
                        self.editing_path = Some(current);
                    }
                }
                if w::icon_button(ui, Icon::Refresh, "Refresh (F5)").clicked() {
                    self.refresh(&ctx, &live);
                }
                ui.add_space(6.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if w::button(ui, Kind::Primary, Some(Icon::Upload), "Upload").clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() {
                            self.upload(&ctx, &live, paths);
                        }
                    }
                    let more = w::icon_button(ui, Icon::More, "More");
                    egui::Popup::menu(&more).show(|ui| {
                        ui.set_min_width(200.0);
                        if ui.button("Upload a folder…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                self.upload(&ctx, &live, vec![p]);
                            }
                        }
                        if ui.button("Measure the whole server").clicked() {
                            self.measure(&ctx, &live, "/".into());
                        }
                        if ui.button("Open terminal here").clicked() {
                            cx.actions.push(Action::TerminalAt(self.current_dir()));
                        }
                        if ui.button("Copy current path").clicked() {
                            ui.ctx().copy_text(self.current_dir());
                        }
                        let mut hidden = settings.show_hidden_files;
                        if w::checkbox(ui, &mut hidden, "Show hidden files").changed() {
                            let mut s = cx.backend.settings.write();
                            s.show_hidden_files = hidden;
                            s.save();
                        }
                    });
                    if w::icon_button(ui, Icon::FilePlus, "New file").clicked() {
                        self.dialog = Some(Dialog::NewFile(String::new()));
                    }
                    if w::icon_button(ui, Icon::FolderPlus, "New folder").clicked() {
                        self.dialog = Some(Dialog::NewFolder(String::new()));
                    }
                    let sizes = w::button_enabled(ui, Kind::Secondary, Some(Icon::Disk), "Sizes", self.measuring.is_none());
                    if sizes.on_hover_text("Show how big every folder is, with everything in it").clicked() {
                        let root = self.current_dir();
                        self.measure(&ctx, &live, root);
                    }
                    ui.add_space(6.0);
                    w::search(ui, &mut self.filter, "Filter", 170.0);
                });
            });
        });

        self.size_line(ui, cx);
        let visible = self.rows(settings.show_hidden_files);

        // Transfers
        if !self.transfers.is_empty() {
            Frame::new().fill(SURFACE_2).inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
                let mut cancel = None;
                for (i, t) in self.transfers.iter().enumerate() {
                    let done = t.progress.done.load(Ordering::Relaxed);
                    let total = t.progress.total.load(Ordering::Relaxed);
                    let secs = t.started.elapsed().as_secs_f64().max(0.1);
                    ui.horizontal(|ui| {
                        icons::show(ui, if t.upload { Icon::Upload } else { Icon::Download }, 14.0, TEXT_3);
                        ui.add_sized(vec2(200.0, 18.0), egui::Label::new(RichText::new(&t.name).color(TEXT)).truncate());
                        let frac = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                        let color = match &t.result {
                            Some(Ok(_)) => OK,
                            Some(Err(_)) => DANGER,
                            None => ACCENT,
                        };
                        w::meter(ui, if t.result.as_ref().map(|r| r.is_ok()).unwrap_or(false) { 1.0 } else { frac }, color, 220.0);
                        let status = match &t.result {
                            Some(Ok(_)) => "Done".to_owned(),
                            Some(Err(e)) => e.clone(),
                            None => format!("{} of {} · {}", fmt::bytes(done as f64), fmt::bytes(total as f64), fmt::rate(done as f64 / secs)),
                        };
                        ui.label(RichText::new(status).size(12.0).color(TEXT_3));
                        if t.result.is_none() {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if w::icon_button(ui, Icon::X, "Cancel").clicked() {
                                    cancel = Some(i);
                                }
                            });
                        }
                    });
                }
                if let Some(i) = cancel {
                    self.transfers[i].progress.cancel.store(true, Ordering::Relaxed);
                }
            });
        }

        if let Some(e) = &self.error {
            Frame::new().inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| w::error_box(ui, e));
        }

        // Header row
        let name_w_min = 200.0;
        let size_w = 90.0;
        let date_w = 140.0;
        let perm_w = 100.0;
        let owner_w = 110.0;
        Frame::new().fill(SURFACE_1).inner_margin(Margin { left: 18, right: 18, top: 2, bottom: 2 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let name_w = (ui.available_width() - size_w - date_w - perm_w - owner_w).max(name_w_min);
                let mut click = |ui: &mut Ui, label: &str, width: f32, by: Option<SortBy>, right: bool| {
                    let active = by.map(|b| b == self.sort).unwrap_or(false);
                    if w::sort_header(ui, label, width, active, self.descending, right) {
                        if let Some(b) = by {
                            if self.sort == b {
                                self.descending = !self.descending;
                            } else {
                                self.sort = b;
                                self.descending = b != SortBy::Name;
                            }
                        }
                    }
                };
                click(ui, "Name", name_w, Some(SortBy::Name), false);
                click(ui, "Size", size_w, Some(SortBy::Size), true);
                click(ui, "Modified", date_w, Some(SortBy::Modified), false);
                click(ui, "Permissions", perm_w, None, false);
                click(ui, "Owner", owner_w, None, false);
            });
        });
        ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), egui::Stroke::new(1.0, BORDER));

        // Rows
        let row_h = 30.0;
        let mut open: Option<Entry> = None;
        let mut menu_action: Option<(&'static str, Entry)> = None;
        let list_rect = ui.available_rect_before_wrap();
        let list_response = ui.interact(list_rect, Id::unique("files-list-bg"), Sense::click());
        if self.loading.is_some() && self.listing.is_none() {
            w::loading(ui, "Reading folder…");
            return;
        }
        if visible.is_empty() && self.listing.is_some() {
            w::empty(ui, Icon::Folder, if self.filter.is_empty() { "This folder is empty" } else { "Nothing matches the filter" }, if self.filter.is_empty() { "Drop files here to upload them." } else { "" });
        }
        ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, visible.len(), |ui, range| {
            for i in range {
                let e = &visible[i];
                let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), row_h), Sense::click_and_drag());
                let selected = self.selected.contains(&e.path);
                let row = rect.shrink2(vec2(8.0, 1.0));
                w::row_bg(ui, row, &r, selected);
                let is_dir = e.kind == "dir" || e.target_kind.as_deref() == Some("dir");
                let sensitive = super::editor::is_sensitive(&e.path);
                let icon = if is_dir { Icon::Folder } else if sensitive { Icon::Lock } else { Icon::FileText };
                let icon_color = if is_dir { ACCENT_HOVER } else if sensitive { WARN } else { TEXT_3 };
                let mut x = row.left() + 10.0;
                let name_w = (row.width() - size_w - date_w - perm_w - owner_w - 20.0).max(name_w_min);
                icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(x + 8.0, row.center().y), vec2(15.0, 15.0)), icon, icon_color);
                let label = if e.kind == "link" { format!("{} →", e.name) } else { e.name.clone() };
                w::clipped_text(ui, Rect::from_min_max(Pos2::new(x + 24.0, row.top()), Pos2::new(x + name_w - 12.0, row.bottom())), &label, body(13.0), if e.name.starts_with('.') { TEXT_2 } else { TEXT }, false);
                x += name_w;
                let size = match self.folder_sizes.get(&e.path).filter(|_| e.kind == "dir") {
                    _ if !is_dir => fmt::bytes(e.size as f64),
                    Some(FolderSize::Bytes(bytes)) => fmt::bytes(bytes as f64),
                    Some(FolderSize::Small) => "< 1 MB".into(),
                    None => "—".into(),
                };
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(x, row.top()), vec2(size_w - 6.0, row_h)), &size, body(12.5), TEXT_3, true);
                x += size_w;
                let date = e.modified.map(fmt::datetime).unwrap_or_default();
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(x + 6.0, row.top()), vec2(date_w - 12.0, row_h)), &date, body(12.5), TEXT_3, false);
                x += date_w;
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(x + 6.0, row.top()), vec2(perm_w - 12.0, row_h)), &e.permissions, mono(12.0), TEXT_3, false);
                x += perm_w;
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(x + 6.0, row.top()), vec2(owner_w - 12.0, row_h)), &format!("{}:{}", e.owner, e.group), body(12.5), TEXT_3, false);

                if r.clicked() {
                    let mods = ui.input(|i| i.modifiers);
                    if mods.command || mods.ctrl {
                        if !self.selected.remove(&e.path) {
                            self.selected.insert(e.path.clone());
                        }
                    } else if mods.shift {
                        if let Some(last) = self.last_clicked {
                            // The list may have become shorter since the last click.
                            let last = last.min(visible.len() - 1);
                            for item in &visible[last.min(i)..=last.max(i)] {
                                self.selected.insert(item.path.clone());
                            }
                        }
                    } else {
                        self.selected.clear();
                        self.selected.insert(e.path.clone());
                    }
                    self.last_clicked = Some(i);
                }
                if r.double_clicked() {
                    open = Some(e.clone());
                }
                if r.secondary_clicked() && !self.selected.contains(&e.path) {
                    self.selected.clear();
                    self.selected.insert(e.path.clone());
                }
                r.context_menu(|ui| {
                    ui.set_min_width(190.0);
                    if ui.button(if is_dir { "Open" } else { "Open in editor" }).clicked() {
                        menu_action = Some(("open", e.clone()));
                    }
                    if is_dir && ui.button("Open terminal here").clicked() {
                        menu_action = Some(("terminal", e.clone()));
                    }
                    if ui.button("Download…").clicked() {
                        menu_action = Some(("download", e.clone()));
                    }
                    ui.separator();
                    if ui.button("Rename…").clicked() {
                        menu_action = Some(("rename", e.clone()));
                    }
                    if ui.button("Duplicate").clicked() {
                        menu_action = Some(("duplicate", e.clone()));
                    }
                    if ui.button("Permissions…").clicked() {
                        menu_action = Some(("chmod", e.clone()));
                    }
                    if ui.button("Copy path").clicked() {
                        menu_action = Some(("copy", e.clone()));
                    }
                    ui.separator();
                    if ui.button(RichText::new("Delete…").color(DANGER)).clicked() {
                        menu_action = Some(("delete", e.clone()));
                    }
                });
            }
        });
        if list_response.clicked() {
            self.selected.clear();
        }
        if hovering_files {
            let rect = list_rect.shrink(12.0);
            ui.painter().rect(rect, R_LG, alpha(ACCENT, 25), egui::Stroke::new(2.0, ACCENT), egui::StrokeKind::Inside);
            ui.painter().text(rect.center(), Align2::CENTER_CENTER, format!("Drop to upload to {}", self.current_dir()), strong(15.0), TEXT);
        }

        // Keyboard
        let typing = ui.ctx().memory(|m| m.focused().is_some());
        if !typing && self.dialog.is_none() {
            let selected: Vec<Entry> = visible.iter().filter(|e| self.selected.contains(&e.path)).cloned().collect();
            if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F5)) {
                self.refresh(&ctx, &live);
            }
            if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Backspace)) {
                if let Some(parent) = self.listing.as_ref().and_then(|l| l.parent.clone()) {
                    self.navigate(&ctx, &live, parent);
                }
            }
            if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter)) && selected.len() == 1 {
                open = Some(selected[0].clone());
            }
            if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F2)) && selected.len() == 1 {
                menu_action = Some(("rename", selected[0].clone()));
            }
            if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Delete)) && !selected.is_empty() {
                // A key is pressed by accident more easily than a menu, so this always asks.
                self.dialog = Some(Dialog::Delete(selected.clone()));
            }
            if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::A)) {
                self.selected = visible.iter().map(|e| e.path.clone()).collect();
            }
        }

        if let Some(e) = open {
            if e.kind == "dir" || e.target_kind.as_deref() == Some("dir") {
                self.navigate(&ctx, &live, e.path.clone());
            } else {
                cx.actions.push(Action::OpenFile(e.path.clone()));
            }
        }
        if let Some((what, e)) = menu_action {
            let selected: Vec<Entry> = visible.iter().filter(|x| self.selected.contains(&x.path)).cloned().collect();
            let many = if selected.len() > 1 && selected.iter().any(|s| s.path == e.path) { selected } else { vec![e.clone()] };
            match what {
                "open" => {
                    if e.kind == "dir" || e.target_kind.as_deref() == Some("dir") {
                        self.navigate(&ctx, &live, e.path.clone());
                    } else {
                        cx.actions.push(Action::OpenFile(e.path.clone()));
                    }
                }
                "terminal" => cx.actions.push(Action::TerminalAt(e.path.clone())),
                "download" => self.download(&ctx, &live, many),
                "rename" => self.dialog = Some(Dialog::Rename(e.clone(), e.name.clone())),
                "chmod" => self.dialog = Some(Dialog::Chmod(e.clone(), format!("{:o}", e.mode & 0o7777))),
                "copy" => ui.ctx().copy_text(e.path.clone()),
                "delete" => {
                    if settings.confirm_delete {
                        self.dialog = Some(Dialog::Delete(many));
                    } else {
                        self.delete(&ctx, &live, many);
                    }
                }
                "duplicate" => {
                    let from = e.path.clone();
                    self.run_op(&ctx, &live, "Duplicated", move |live| {
                        Box::pin(async move {
                            let sftp = live.session.sftp().await?;
                            let to = files::free_remote_name(&sftp, &from).await;
                            files::copy(&live.session.ssh, &from, &to).await
                        })
                    });
                }
                _ => {}
            }
        }
        self.dialogs(&ctx, &live);
    }

    fn delete(&mut self, ctx: &egui::Context, live: &Arc<Live>, entries: Vec<Entry>) {
        self.deleting = entries.iter().map(|e| (e.path.clone(), if e.kind == "dir" { 0 } else { e.size })).collect();
        self.run_op(ctx, live, "Deleted", move |live| {
            Box::pin(async move {
                let sftp = live.session.sftp().await?;
                for e in &entries {
                    files::delete(&live.session.ssh, &sftp, &e.path).await?;
                    crate::store::audit(live.name(), "file.delete", &e.path, true, "");
                }
                Ok(())
            })
        });
        self.selected.clear();
    }

    fn dialogs(&mut self, ctx: &egui::Context, live: &Arc<Live>) {
        let Some(dialog) = &mut self.dialog else { return };
        let mut close = false;
        let mut submit = false;
        let title = match dialog {
            Dialog::NewFolder(_) => "New folder",
            Dialog::NewFile(_) => "New file",
            Dialog::Rename(..) => "Rename",
            Dialog::Chmod(..) => "Permissions",
            Dialog::Delete(_) => "Delete",
        };
        let modal = egui::Modal::new(Id::unique("files-dialog")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(380.0);
            w::title(ui, title);
            ui.add_space(12.0);
            let enter = ui.input(|i| i.key_pressed(Key::Enter));
            match dialog {
                Dialog::NewFolder(name) | Dialog::NewFile(name) | Dialog::Rename(_, name) => {
                    let r = w::input(ui, name, "Name", 380.0);
                    r.request_focus();
                    if enter {
                        submit = true;
                    }
                }
                Dialog::Chmod(entry, mode) => {
                    w::muted(ui, &entry.path);
                    ui.add_space(8.0);
                    let mut bits = u32::from_str_radix(mode.trim(), 8).unwrap_or(entry.mode & 0o777);
                    egui::Grid::new("chmod").num_columns(4).spacing(vec2(18.0, 8.0)).show(ui, |ui| {
                        ui.label("");
                        for h in ["Read", "Write", "Run"] {
                            ui.label(RichText::new(h).color(TEXT_3));
                        }
                        ui.end_row();
                        for (row, shift) in [("Owner", 6), ("Group", 3), ("Others", 0)] {
                            ui.label(RichText::new(row).color(TEXT_2));
                            for bit in [4u32, 2, 1] {
                                let mask = bit << shift;
                                let mut on = bits & mask != 0;
                                if w::checkbox(ui, &mut on, "").changed() {
                                    bits = if on { bits | mask } else { bits & !mask };
                                    *mode = format!("{bits:o}");
                                }
                            }
                            ui.end_row();
                        }
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Octal").color(TEXT_3));
                        w::input(ui, mode, "644", 80.0);
                    });
                    if enter {
                        submit = true;
                    }
                }
                Dialog::Delete(entries) => {
                    let text = if entries.len() == 1 { format!("Delete {}? This cannot be undone.", entries[0].name) } else { format!("Delete {} items? This cannot be undone.", entries.len()) };
                    ui.add(egui::Label::new(RichText::new(text).color(TEXT_2)).wrap());
                    if entries.iter().any(|e| e.kind == "dir") {
                        ui.add_space(6.0);
                        ui.label(RichText::new("Folders are deleted with everything inside them.").color(WARN));
                    }
                }
            }
            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (label, kind) = match dialog {
                    Dialog::Delete(_) => ("Delete", Kind::Danger),
                    Dialog::Chmod(..) => ("Apply", Kind::Primary),
                    Dialog::Rename(..) => ("Rename", Kind::Primary),
                    _ => ("Create", Kind::Primary),
                };
                if w::button(ui, kind, None, label).clicked() {
                    submit = true;
                }
                if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                    close = true;
                }
            });
        });
        if modal.should_close() {
            close = true;
        }
        if submit {
            let dir = self.current_dir();
            let taken = self.dialog.take();
            match taken {
                Some(Dialog::NewFolder(name)) if !name.trim().is_empty() => {
                    let path = files::join(&dir, name.trim());
                    self.run_op(ctx, live, "Folder created", move |live| Box::pin(async move { files::mkdir(&*live.session.sftp().await?, &path).await }));
                }
                Some(Dialog::NewFile(name)) if !name.trim().is_empty() => {
                    let path = files::join(&dir, name.trim());
                    self.run_op(ctx, live, "File created", move |live| Box::pin(async move { files::create_file(&*live.session.sftp().await?, &path).await }));
                }
                Some(Dialog::Rename(entry, name)) if !name.trim().is_empty() && name.trim() != entry.name => {
                    let to = files::join(&files::parent(&entry.path).unwrap_or(dir), name.trim());
                    let from = entry.path.clone();
                    self.run_op(ctx, live, "Renamed", move |live| Box::pin(async move { files::rename(&*live.session.sftp().await?, &from, &to).await }));
                }
                Some(Dialog::Chmod(entry, mode)) => match u32::from_str_radix(mode.trim(), 8) {
                    Ok(bits) if bits <= 0o7777 => {
                        let path = entry.path.clone();
                        self.run_op(ctx, live, "Permissions changed", move |live| Box::pin(async move { files::chmod(&*live.session.sftp().await?, &path, bits).await }));
                    }
                    _ => {
                        self.dialog = Some(Dialog::Chmod(entry, mode));
                    }
                },
                Some(Dialog::Delete(entries)) => self.delete(ctx, live, entries),
                _ => {}
            }
        } else if close {
            self.dialog = None;
        }
    }
}
