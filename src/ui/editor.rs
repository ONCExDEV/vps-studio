//! The code editor. Text lives in a rope and only the visible lines are laid
//! out and drawn, so files of hundreds of megabytes open and scroll smoothly.
//! Files are streamed over SFTP with progress; very large files open as a
//! read-only preview of their first part, and files that are not UTF-8 open
//! read-only instead of being silently damaged on save.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use egui::text::{LayoutJob, TextFormat};
use egui::{vec2, Align, Align2, Color32, CursorIcon, Event, EventFilter, Frame, Id, Key, Layout, Margin, Modifiers, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Ui};
use ropey::Rope;

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Kind};
use super::{fmt, Action, Ctx};
use crate::backend::Live;
use crate::error::{AppError, AppResult};
use crate::rt::{take, Task};

/// Files up to this size open fully and are editable.
const EDIT_LIMIT: u64 = 256 * 1024 * 1024;
/// Larger files show this much of their start, read-only.
const PREVIEW_BYTES: u64 = 16 * 1024 * 1024;
const TAB: usize = 4;

struct Loaded {
    rope: Rope,
    crlf: bool,
    readonly: Option<String>,
    /// Read-only only because of file permissions: admin rights can save it.
    admin_only: bool,
    mtime: Option<u64>,
    size: u64,
    max_cols: usize,
    binary: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Sel {
    anchor: usize,
    head: usize,
}

impl Sel {
    fn caret(at: usize) -> Self {
        Sel { anchor: at, head: at }
    }
    fn range(&self) -> (usize, usize) {
        (self.anchor.min(self.head), self.anchor.max(self.head))
    }
    fn is_empty(&self) -> bool {
        self.anchor == self.head
    }
}

#[derive(Clone)]
struct Edit {
    at: usize,
    removed: String,
    inserted: String,
    before: Sel,
    after: Sel,
    time: Instant,
}

#[derive(Default)]
struct Find {
    open: bool,
    replace_open: bool,
    query: String,
    replacement: String,
    case: bool,
    count: Option<usize>,
    counted_for: (String, u64, bool),
    focus: bool,
}

struct Doc {
    rope: Rope,
    crlf: bool,
    readonly: Option<String>,
    admin_only: bool,
    /// Saved through root or sudo.
    via_admin: bool,
    mtime: Option<u64>,
    size: u64,
    max_cols: usize,
    sel: Sel,
    desired_col: Option<usize>,
    undo: Vec<Edit>,
    redo: Vec<Edit>,
    rev: u64,
    saved_rev: u64,
    scroll_to_cursor: bool,
    lang: Lang,
    find: Find,
    goto: Option<String>,
    revealed: bool,
    dragging: bool,
}

enum State {
    Loading { progress: Arc<AtomicU64>, total: Arc<AtomicU64>, task: Task<AppResult<Loaded>> },
    Binary(Loaded),
    Ready(Doc),
    Failed(String),
}

struct Tab {
    id: u64,
    path: String,
    name: String,
    state: State,
    saving: Option<Task<AppResult<Option<u64>>>>,
    conflict: bool,
    confirm_close: bool,
}

#[derive(Default)]
pub struct View {
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    open_path: String,
}

fn file_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_owned()
}

/// Files that likely hold secrets are hidden until the user asks.
pub fn is_sensitive(path: &str) -> bool {
    let name = file_name(path).to_lowercase();
    name.starts_with(".env")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name == "id_rsa"
        || name == "id_ed25519"
        || name == "id_ecdsa"
        || name == "authorized_keys"
        || name == "shadow"
        || name.contains("secret")
        || name.contains("credentials")
        || name == ".netrc"
        || name == ".pgpass"
}

async fn load(live: Arc<Live>, path: String, progress: Arc<AtomicU64>, total: Arc<AtomicU64>, ctx: egui::Context, force_text: bool) -> AppResult<Loaded> {
    use tokio::io::AsyncReadExt;
    let sftp = live.session.sftp().await?;
    let attrs = sftp.metadata(path.clone()).await?;
    if attrs.is_dir() {
        return Err(AppError::msg("That is a folder"));
    }
    let size = attrs.size.unwrap_or(0);
    let limit = if size > EDIT_LIMIT { PREVIEW_BYTES } else { size.max(1) };
    total.store(limit, Ordering::Relaxed);
    let mut file = sftp.open(path.clone()).await?;
    let mut data = Vec::with_capacity(limit.min(EDIT_LIMIT) as usize);
    let mut buf = vec![0u8; 256 * 1024];
    let mut last_repaint = Instant::now();
    loop {
        if data.len() as u64 >= limit && size > EDIT_LIMIT {
            break;
        }
        let n = file.read(&mut buf).await.map_err(|e| AppError::msg(e.to_string()))?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        progress.store(data.len() as u64, Ordering::Relaxed);
        if last_repaint.elapsed().as_millis() > 50 {
            ctx.request_repaint();
            last_repaint = Instant::now();
        }
    }
    drop(file);
    let truncated = size > EDIT_LIMIT;
    if truncated {
        data.truncate(PREVIEW_BYTES as usize);
    }
    let writable = !truncated && sftp.open_with_flags(path.clone(), russh_sftp::protocol::OpenFlags::WRITE).await.is_ok();
    let mtime = attrs.mtime.map(u64::from);

    tokio::task::spawn_blocking(move || {
        let binary = data[..data.len().min(8000)].contains(&0);
        if binary && !force_text {
            return Ok(Loaded { rope: Rope::new(), crlf: false, readonly: None, admin_only: false, mtime, size, max_cols: 0, binary: true });
        }
        let mut readonly = None;
        let mut admin_only = false;
        let text = match String::from_utf8(data) {
            Ok(t) => t,
            Err(e) => {
                let bytes = e.into_bytes();
                // A cut inside a multi-byte character at the end of a preview is fine.
                let lossy = String::from_utf8_lossy(&bytes).into_owned();
                if !truncated {
                    readonly = Some("This file is not UTF-8 text, so it is opened read-only to avoid damaging it.".to_owned());
                }
                lossy
            }
        };
        if truncated {
            readonly = Some(format!("This file is {}. The first {} are shown, read-only. Download it to work with the whole file.", fmt::bytes(size as f64), fmt::bytes(PREVIEW_BYTES as f64)));
        } else if !writable && readonly.is_none() {
            readonly = Some("You do not have permission to change this file.".to_owned());
            admin_only = true;
        }
        let crlf = text[..text.len().min(64 * 1024)].contains("\r\n");
        let rope = Rope::from_str(&text);
        drop(text);
        let mut max_cols = 0;
        for line in rope.lines() {
            max_cols = max_cols.max(line.len_chars());
        }
        Ok(Loaded { rope, crlf, readonly, admin_only, mtime, size, max_cols, binary: false })
    })
    .await
    .map_err(|e| AppError::msg(e.to_string()))?
}

impl View {
    pub fn dirty_count(&self) -> usize {
        self.tabs.iter().filter(|t| matches!(&t.state, State::Ready(d) if d.rev != d.saved_rev)).count()
    }

    pub fn open(&mut self, ctx: &egui::Context, live: &Arc<Live>, path: String) {
        if let Some(i) = self.tabs.iter().position(|t| t.path == path) {
            self.active = i;
            return;
        }
        let tab = self.start_load(ctx, live, path, false);
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    fn start_load(&mut self, ctx: &egui::Context, live: &Arc<Live>, path: String, force_text: bool) -> Tab {
        self.next_id += 1;
        let progress = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));
        let task = Task::spawn(ctx, load(live.clone(), path.clone(), progress.clone(), total.clone(), ctx.clone(), force_text));
        Tab { id: self.next_id, name: file_name(&path), path, state: State::Loading { progress, total, task }, saving: None, conflict: false, confirm_close: false }
    }

    pub fn background(&mut self, cx: &mut Ctx) {
        for tab in &mut self.tabs {
            if let State::Loading { task, .. } = &tab.state {
                if let Some(result) = task.poll() {
                    tab.state = match result {
                        Ok(l) if l.binary => State::Binary(l),
                        Ok(l) => State::Ready(Doc {
                            lang: Lang::detect(&tab.path),
                            revealed: !is_sensitive(&tab.path),
                            rope: l.rope,
                            crlf: l.crlf,
                            readonly: l.readonly,
                            admin_only: l.admin_only,
                            via_admin: false,
                            mtime: l.mtime,
                            size: l.size,
                            max_cols: l.max_cols,
                            sel: Sel::caret(0),
                            desired_col: None,
                            undo: Vec::new(),
                            redo: Vec::new(),
                            rev: 0,
                            saved_rev: 0,
                            scroll_to_cursor: false,
                            find: Find::default(),
                            goto: None,
                            dragging: false,
                        }),
                        Err(e) => State::Failed(e.to_string()),
                    };
                }
            }
            if let Some(result) = take(&mut tab.saving) {
                match result {
                    Ok(mtime) => {
                        if let State::Ready(doc) = &mut tab.state {
                            doc.mtime = mtime;
                            doc.saved_rev = doc.rev;
                            doc.size = doc.rope.len_bytes() as u64;
                        }
                        tab.conflict = false;
                        cx.success(format!("Saved {}", tab.name));
                    }
                    Err(e) if e.to_string().contains("CONFLICT") => tab.conflict = true,
                    Err(e) => cx.error(format!("Could not save {}: {e}", tab.name)),
                }
            }
        }
    }

    fn save(&mut self, ctx: &egui::Context, live: &Arc<Live>, index: usize, force: bool) {
        let Some(tab) = self.tabs.get_mut(index) else { return };
        let State::Ready(doc) = &tab.state else { return };
        if doc.readonly.is_some() || tab.saving.is_some() {
            return;
        }
        let content = doc.rope.to_string();
        let mtime = doc.mtime;
        let via_admin = doc.via_admin;
        let path = tab.path.clone();
        let live = live.clone();
        tab.saving = Some(Task::spawn(ctx, async move {
            let result = if via_admin {
                let privilege = live.session.privilege.lock().await;
                crate::files::write_text_elevated(live.session.ssh.as_ref(), &privilege, &path, &content, mtime, force).await
            } else {
                let sftp = live.session.sftp().await?;
                crate::files::write_text(&live.session.ssh, &sftp, &path, &content, mtime, force).await
            };
            crate::store::audit(live.name(), "file.save", &path, result.is_ok(), "");
            result
        }));
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        self.background(cx);
        let ctx = ui.ctx().clone();
        let font_size = cx.settings().editor_font_size.clamp(9.0, 28.0);

        if self.tabs.is_empty() {
            Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                w::empty(ui, Icon::Code, "No file open", "Open a file from Files, or type a path below.");
                ui.vertical_centered(|ui| {
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - 420.0).max(0.0) / 2.0);
                        let r = w::input(ui, &mut self.open_path, "/etc/nginx/nginx.conf", 320.0);
                        let enter = w::submitted(ui, &r);
                        if (w::button(ui, Kind::Primary, None, "Open").clicked() || enter) && !self.open_path.trim().is_empty() {
                            let path = self.open_path.trim().to_owned();
                            self.open(&ctx, cx.live, path);
                        }
                    });
                });
            });
            return;
        }
        self.active = self.active.min(self.tabs.len() - 1);

        // Tabs
        let mut close = None;
        let mut select = None;
        Frame::new().fill(BG).inner_margin(Margin { left: 8, right: 8, top: 6, bottom: 0 }).show(ui, |ui| {
            ScrollArea::horizontal().id_salt("editor-tabs").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    for (i, tab) in self.tabs.iter().enumerate() {
                        let selected = i == self.active;
                        let dirty = matches!(&tab.state, State::Ready(d) if d.rev != d.saved_rev);
                        let g = ui.painter().layout_no_wrap(tab.name.clone(), body(12.5), TEXT);
                        let (rect, r) = ui.allocate_exact_size(vec2((g.size().x + 52.0).min(260.0), 30.0), Sense::click());
                        let fill = if selected { SURFACE_1 } else if r.hovered() { SURFACE_1 } else { Color32::TRANSPARENT };
                        ui.painter().rect_filled(rect, egui::CornerRadius { nw: 6, ne: 6, sw: 0, se: 0 }, fill);
                        icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 14.0, rect.center().y), vec2(13.0, 13.0)), Icon::FileText, if selected { ACCENT_HOVER } else { TEXT_3 });
                        let tr = Rect::from_min_max(Pos2::new(rect.left() + 26.0, rect.top()), Pos2::new(rect.right() - 24.0, rect.bottom()));
                        w::clipped_text(ui, tr, &tab.name, body(12.5), if selected { TEXT } else { TEXT_3 }, false);
                        let xr_rect = Rect::from_center_size(Pos2::new(rect.right() - 13.0, rect.center().y), vec2(16.0, 16.0));
                        let xr = ui.interact(xr_rect, Id::unique(("eclose", tab.id)), Sense::click());
                        if dirty && !xr.hovered() {
                            ui.painter().circle_filled(xr_rect.center(), 3.5, ACCENT_HOVER);
                        } else if r.hovered() || selected || xr.hovered() {
                            if xr.hovered() {
                                ui.painter().rect_filled(xr_rect, 4.0, SURFACE_3);
                            }
                            icons::paint(ui.painter(), xr_rect.shrink(3.5), Icon::X, TEXT_3);
                        }
                        if xr.clicked() {
                            close = Some(i);
                        } else if r.clicked() {
                            select = Some(i);
                        }
                        if r.middle_clicked() {
                            close = Some(i);
                        }
                        r.on_hover_text(&tab.path);
                    }
                });
            });
        });
        if let Some(i) = select {
            self.active = i;
        }
        if let Some(i) = close {
            let dirty = matches!(&self.tabs[i].state, State::Ready(d) if d.rev != d.saved_rev);
            if dirty {
                self.tabs[i].confirm_close = true;
                self.active = i;
            } else {
                self.tabs.remove(i);
                self.active = self.active.min(self.tabs.len().saturating_sub(1));
                return;
            }
        }

        let index = self.active;
        let live = cx.live.clone();
        let mut do_save = false;
        let mut force_save = false;
        let mut reload = false;
        let mut open_as_text = false;
        let mut discard_close = false;
        {
            let tab = &mut self.tabs[index];
            let saving = tab.saving.is_some();
            match &mut tab.state {
                State::Loading { progress, total, .. } => {
                    let done = progress.load(Ordering::Relaxed);
                    let all = total.load(Ordering::Relaxed).max(1);
                    Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(ui.available_height() * 0.3);
                            ui.label(RichText::new(format!("Opening {}", tab.name)).font(strong(15.0)).color(TEXT));
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.add_space((ui.available_width() - 320.0) / 2.0);
                                w::meter(ui, done as f32 / all as f32, ACCENT, 320.0);
                            });
                            ui.add_space(6.0);
                            w::muted(ui, &format!("{} of {}", fmt::bytes(done as f64), fmt::bytes(all as f64)));
                        });
                    });
                }
                State::Failed(e) => {
                    let e = e.clone();
                    Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                        w::error_box(ui, &format!("{} could not be opened: {e}", tab.path));
                        ui.add_space(10.0);
                        if w::button(ui, Kind::Secondary, Some(Icon::Refresh), "Try again").clicked() {
                            reload = true;
                        }
                    });
                }
                State::Binary(l) => {
                    let size = l.size;
                    Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                        w::empty(ui, Icon::File, "This looks like a binary file", &format!("{} · {}", tab.path, fmt::bytes(size as f64)));
                        ui.vertical_centered(|ui| {
                            ui.add_space(10.0);
                            if w::button(ui, Kind::Secondary, None, "Open as text anyway (read-only)").clicked() {
                                open_as_text = true;
                            }
                        });
                    });
                }
                State::Ready(doc) => {
                    if tab.confirm_close {
                        Frame::new().fill(soft(WARN)).inner_margin(Margin::symmetric(14, 8)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                icons::show(ui, Icon::Alert, 15.0, WARN);
                                ui.label(RichText::new(format!("{} has unsaved changes.", tab.name)).color(TEXT));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if w::button(ui, Kind::Primary, None, "Save").clicked() {
                                        do_save = true;
                                        tab.confirm_close = false;
                                    }
                                    if w::button(ui, Kind::Danger, None, "Discard").clicked() {
                                        discard_close = true;
                                    }
                                    if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                                        tab.confirm_close = false;
                                    }
                                });
                            });
                        });
                    }
                    if tab.conflict {
                        Frame::new().fill(soft(DANGER)).inner_margin(Margin::symmetric(14, 8)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                icons::show(ui, Icon::Alert, 15.0, DANGER);
                                ui.label(RichText::new("The file changed on the server after you opened it.").color(TEXT));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if w::button(ui, Kind::Danger, None, "Overwrite").clicked() {
                                        force_save = true;
                                    }
                                    if w::button(ui, Kind::Secondary, None, "Reload (lose my changes)").clicked() {
                                        reload = true;
                                    }
                                });
                            });
                        });
                    }
                    // Files that need admin rights become editable once those are available.
                    let (admin, can_unlock) = cx.live.session.privilege.try_lock().map(|p| (p.available(), p.status().can_unlock)).unwrap_or((false, false));
                    if doc.admin_only && admin && doc.readonly.is_some() {
                        doc.readonly = None;
                        doc.via_admin = true;
                    }
                    let notice = if let Some(reason) = &doc.readonly {
                        Some((Icon::Lock, reason.clone(), doc.admin_only && can_unlock))
                    } else if doc.via_admin {
                        Some((Icon::Shield, "This file belongs to another user. Saving uses your admin rights.".to_owned(), false))
                    } else {
                        None
                    };
                    if let Some((icon, text, offer_unlock)) = notice {
                        Frame::new().fill(soft(INFO)).inner_margin(Margin::symmetric(16, 7)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                icons::show(ui, icon, 14.0, INFO);
                                ui.add_space(2.0);
                                ui.label(RichText::new(text).size(12.5).color(TEXT_2));
                                if offer_unlock {
                                    ui.add_space(6.0);
                                    if ui.add(egui::Label::new(RichText::new("Unlock to edit").size(12.5).color(ACCENT)).sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                        cx.actions.push(Action::UnlockPrivilege);
                                    }
                                }
                            });
                        });
                    }
                    if !doc.revealed {
                        Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                            w::empty(ui, Icon::Lock, "This file may contain secrets", &tab.path);
                            ui.vertical_centered(|ui| {
                                w::muted(ui, "It stays hidden so passwords and keys do not end up in screenshots or recordings.");
                                ui.add_space(12.0);
                                if w::button(ui, Kind::Primary, Some(Icon::Eye), "Show contents").clicked() {
                                    doc.revealed = true;
                                }
                            });
                        });
                    } else {
                        let action = editor_body(ui, doc, tab.id, font_size, saving);
                        if action.save {
                            do_save = true;
                        }
                        status_line(ui, doc, &tab.path, saving);
                    }
                }
            }
        }
        if do_save || force_save {
            self.save(&ctx, &live, index, force_save);
        }
        if discard_close {
            self.tabs.remove(index);
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
        } else if reload || open_as_text {
            let path = self.tabs[index].path.clone();
            let fresh = self.start_load(&ctx, &live, path, open_as_text);
            self.tabs[index] = fresh;
        }
    }
}

struct BodyAction {
    save: bool,
}

fn status_line(ui: &mut Ui, doc: &Doc, path: &str, saving: bool) {
    let line = doc.rope.char_to_line(doc.sel.head);
    let col = doc.sel.head - doc.rope.line_to_char(line);
    Frame::new().fill(BG).inner_margin(Margin::symmetric(12, 0)).show(ui, |ui| {
        ui.set_height(24.0);
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            let s = |ui: &mut Ui, t: String| {
                ui.label(RichText::new(t).size(11.5).color(TEXT_3));
            };
            s(ui, path.to_owned());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                s(ui, doc.lang.name().to_owned());
                s(ui, if doc.crlf { "CRLF".into() } else { "LF".into() });
                s(ui, "UTF-8".into());
                let lines = doc.rope.len_lines();
                s(ui, if lines == 1 { "1 line".into() } else { format!("{} lines", fmt::number(lines as u64)) });
                let (a, b) = doc.sel.range();
                if a != b {
                    s(ui, format!("{} selected", fmt::number((b - a) as u64)));
                }
                s(ui, format!("Ln {}, Col {}", line + 1, col + 1));
                if saving {
                    s(ui, "Saving…".into());
                } else if doc.rev != doc.saved_rev {
                    ui.label(RichText::new("Modified").size(11.5).color(ACCENT_HOVER));
                }
            });
        });
    });
}

// ------------------------------------------------------------------ editing

impl Doc {
    fn line_text(&self, line: usize) -> String {
        let slice = self.rope.line(line);
        let mut s: String = slice.into();
        while s.ends_with('\n') || s.ends_with('\r') {
            s.pop();
        }
        s
    }

    fn line_len(&self, line: usize) -> usize {
        let slice = self.rope.line(line);
        let mut n = slice.len_chars();
        if n > 0 && slice.char(n - 1) == '\n' {
            n -= 1;
            if n > 0 && slice.char(n - 1) == '\r' {
                n -= 1;
            }
        }
        n
    }

    fn pos(&self, idx: usize) -> (usize, usize) {
        let line = self.rope.char_to_line(idx);
        (line, idx - self.rope.line_to_char(line))
    }

    fn idx(&self, line: usize, col: usize) -> usize {
        let line = line.min(self.rope.len_lines().saturating_sub(1));
        self.rope.line_to_char(line) + col.min(self.line_len(line))
    }

    fn visual_col(&self, line: usize, col: usize) -> usize {
        let slice = self.rope.line(line);
        let mut v = 0;
        for (i, c) in slice.chars().enumerate() {
            if i >= col {
                break;
            }
            v += if c == '\t' { TAB - v % TAB } else { 1 };
        }
        v
    }

    fn col_for_visual(&self, line: usize, target: usize) -> usize {
        let slice = self.rope.line(line);
        let len = self.line_len(line);
        let mut v = 0;
        for (i, c) in slice.chars().enumerate() {
            if i >= len {
                return len;
            }
            let w = if c == '\t' { TAB - v % TAB } else { 1 };
            if v + w / 2 >= target && v + w > target {
                return if target - v > w / 2 { i + 1 } else { i };
            }
            v += w;
        }
        len
    }

    fn selected_text(&self) -> String {
        let (a, b) = self.sel.range();
        self.rope.slice(a..b).to_string()
    }

    fn apply(&mut self, at: usize, remove_len: usize, insert: &str, after: Sel, merge: bool) {
        if self.readonly.is_some() {
            return;
        }
        let removed = self.rope.slice(at..at + remove_len).to_string();
        self.rope.remove(at..at + remove_len);
        self.rope.insert(at, insert);
        let edit = Edit { at, removed, inserted: insert.to_owned(), before: self.sel, after, time: Instant::now() };
        let mut merged = false;
        if merge {
            if let Some(last) = self.undo.last_mut() {
                let typing = last.removed.is_empty() && edit.removed.is_empty() && last.at + last.inserted.chars().count() == at && last.time.elapsed().as_millis() < 1200 && !insert.contains('\n');
                if typing {
                    last.inserted.push_str(insert);
                    last.after = after;
                    last.time = edit.time;
                    merged = true;
                }
            }
        }
        if !merged {
            self.undo.push(edit);
            if self.undo.len() > 2000 {
                self.undo.remove(0);
            }
        }
        self.redo.clear();
        self.sel = after;
        self.rev += 1;
        self.desired_col = None;
        self.scroll_to_cursor = true;
        let line = self.rope.char_to_line(at);
        self.max_cols = self.max_cols.max(self.line_len(line));
    }

    fn insert(&mut self, text: &str, merge: bool) {
        let (a, b) = self.sel.range();
        let end = a + text.chars().count();
        self.apply(a, b - a, text, Sel::caret(end), merge && a == b);
    }

    fn newline(&self) -> &'static str {
        if self.crlf {
            "\r\n"
        } else {
            "\n"
        }
    }

    fn undo(&mut self) {
        if let Some(e) = self.undo.pop() {
            let len = e.inserted.chars().count();
            self.rope.remove(e.at..e.at + len);
            self.rope.insert(e.at, &e.removed);
            self.sel = e.before;
            self.redo.push(e);
            self.rev += 1;
            self.scroll_to_cursor = true;
        }
    }

    fn redo(&mut self) {
        if let Some(e) = self.redo.pop() {
            let len = e.removed.chars().count();
            self.rope.remove(e.at..e.at + len);
            self.rope.insert(e.at, &e.inserted);
            self.sel = e.after;
            self.undo.push(e);
            self.rev += 1;
            self.scroll_to_cursor = true;
        }
    }

    fn move_to(&mut self, idx: usize, extend: bool) {
        let idx = idx.min(self.rope.len_chars());
        self.sel = if extend { Sel { anchor: self.sel.anchor, head: idx } } else { Sel::caret(idx) };
        self.scroll_to_cursor = true;
    }

    fn word_boundary(&self, from: usize, forward: bool) -> usize {
        let len = self.rope.len_chars();
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let mut i = from;
        if forward {
            while i < len && !is_word(self.rope.char(i)) && self.rope.char(i) != '\n' {
                i += 1;
            }
            while i < len && is_word(self.rope.char(i)) {
                i += 1;
            }
            if i == from && i < len {
                i += 1;
            }
        } else {
            while i > 0 && !is_word(self.rope.char(i - 1)) && self.rope.char(i - 1) != '\n' {
                i -= 1;
            }
            while i > 0 && is_word(self.rope.char(i - 1)) {
                i -= 1;
            }
            if i == from && i > 0 {
                i -= 1;
            }
        }
        i
    }

    fn select_word(&mut self, idx: usize) {
        let len = self.rope.len_chars();
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let mut a = idx;
        let mut b = idx;
        while a > 0 && is_word(self.rope.char(a - 1)) {
            a -= 1;
        }
        while b < len && is_word(self.rope.char(b)) {
            b += 1;
        }
        self.sel = Sel { anchor: a, head: b };
    }

    fn vertical(&mut self, delta: isize, extend: bool) {
        let (line, col) = self.pos(self.sel.head);
        let vcol = self.desired_col.unwrap_or_else(|| self.visual_col(line, col));
        let last = self.rope.len_lines().saturating_sub(1) as isize;
        let target = (line as isize + delta).clamp(0, last) as usize;
        let idx = if delta < 0 && line == 0 {
            0
        } else if delta > 0 && line as isize == last {
            self.rope.len_chars()
        } else {
            let c = self.col_for_visual(target, vcol);
            self.idx(target, c)
        };
        self.move_to(idx, extend);
        self.desired_col = Some(vcol);
    }

    fn line_range_of_selection(&self) -> (usize, usize) {
        let (a, b) = self.sel.range();
        let first = self.rope.char_to_line(a);
        let mut last = self.rope.char_to_line(b);
        if b > a && b == self.rope.line_to_char(last) && last > first {
            last -= 1;
        }
        (first, last)
    }

    fn indent(&mut self, outdent: bool) {
        let (first, last) = self.line_range_of_selection();
        let start = self.rope.line_to_char(first);
        let end = self.idx(last, self.line_len(last));
        let mut out = String::new();
        for l in first..=last {
            let text = self.line_text(l);
            let line = if outdent {
                let strip = text.chars().take(TAB).take_while(|c| *c == ' ').count();
                if text.starts_with('\t') {
                    text[1..].to_owned()
                } else {
                    text[strip..].to_owned()
                }
            } else if text.is_empty() {
                text
            } else {
                format!("{}{}", " ".repeat(TAB), text)
            };
            out.push_str(&line);
            if l < last {
                out.push_str(self.newline());
            }
        }
        let new_end = start + out.chars().count();
        self.apply(start, end - start, &out, Sel { anchor: start, head: new_end }, false);
    }

    fn toggle_comment(&mut self) {
        let Some(token) = self.lang.comment() else { return };
        let (first, last) = self.line_range_of_selection();
        let lines: Vec<String> = (first..=last).map(|l| self.line_text(l)).collect();
        let all_commented = lines.iter().filter(|l| !l.trim().is_empty()).all(|l| l.trim_start().starts_with(token));
        let start = self.rope.line_to_char(first);
        let end = self.idx(last, self.line_len(last));
        let nl = self.newline();
        let out: Vec<String> = lines
            .iter()
            .map(|l| {
                if l.trim().is_empty() {
                    l.clone()
                } else if all_commented {
                    let indent = l.len() - l.trim_start().len();
                    let rest = &l[indent + token.len()..];
                    format!("{}{}", &l[..indent], rest.strip_prefix(' ').unwrap_or(rest))
                } else {
                    let indent = l.len() - l.trim_start().len();
                    format!("{}{} {}", &l[..indent], token, &l[indent..])
                }
            })
            .collect();
        let joined = out.join(nl);
        let new_end = start + joined.chars().count();
        self.apply(start, end - start, &joined, Sel { anchor: start, head: new_end }, false);
    }

    fn find_next(&mut self, forward: bool) -> bool {
        let query = self.find.query.clone();
        if query.is_empty() {
            return false;
        }
        let case = self.find.case;
        let q = if case { query.clone() } else { query.to_lowercase() };
        let qlen = query.chars().count();
        let lines = self.rope.len_lines();
        let (a, b) = self.sel.range();
        let start = if forward { b } else { a };
        let (start_line, start_col) = self.pos(start);
        for step in 0..=lines {
            let line = if forward { (start_line + step) % lines } else { (start_line + lines - step % lines) % lines };
            let text = self.line_text(line);
            let hay = if case { text.clone() } else { text.to_lowercase() };
            // Byte offsets of matches, converted to char columns.
            let mut found: Option<usize> = None;
            let cols: Vec<usize> = hay.match_indices(&q).map(|(byte, _)| hay[..byte].chars().count()).collect();
            if forward {
                for c in cols {
                    if step > 0 || c >= start_col {
                        found = Some(c);
                        break;
                    }
                }
            } else {
                for c in cols.into_iter().rev() {
                    if step > 0 || c + qlen <= start_col {
                        found = Some(c);
                        break;
                    }
                }
            }
            if let Some(c) = found {
                let at = self.rope.line_to_char(line) + c;
                self.sel = Sel { anchor: at, head: at + qlen };
                self.scroll_to_cursor = true;
                return true;
            }
            if step == lines {
                break;
            }
        }
        false
    }

    fn count_matches(&mut self) {
        let key = (self.find.query.clone(), self.rev, self.find.case);
        if self.find.counted_for == key {
            return;
        }
        self.find.counted_for = key;
        if self.find.query.is_empty() || self.rope.len_chars() > 8_000_000 {
            self.find.count = None;
            return;
        }
        let q = if self.find.case { self.find.query.clone() } else { self.find.query.to_lowercase() };
        let mut count = 0;
        for line in self.rope.lines() {
            let s: String = line.into();
            let s = if self.find.case { s } else { s.to_lowercase() };
            count += s.matches(&q).count();
        }
        self.find.count = Some(count);
    }

    fn replace_one(&mut self) {
        let selected = self.selected_text();
        let matches = if self.find.case { selected == self.find.query } else { selected.to_lowercase() == self.find.query.to_lowercase() };
        if matches && !selected.is_empty() {
            let r = self.find.replacement.clone();
            self.insert(&r, false);
        }
        self.find_next(true);
    }

    fn replace_all(&mut self) -> usize {
        if self.find.query.is_empty() {
            return 0;
        }
        let text = self.rope.to_string();
        let (new, count) = if self.find.case {
            let c = text.matches(&self.find.query).count();
            (text.replace(&self.find.query, &self.find.replacement), c)
        } else {
            replace_case_insensitive(&text, &self.find.query, &self.find.replacement)
        };
        if count > 0 {
            let len = self.rope.len_chars();
            self.apply(0, len, &new, Sel::caret(0), false);
        }
        count
    }
}

fn replace_case_insensitive(text: &str, query: &str, replacement: &str) -> (String, usize) {
    let lower = text.to_lowercase();
    let q = query.to_lowercase();
    if lower.len() != text.len() {
        // Lowercasing changed byte lengths (rare scripts); fall back to exact matching.
        let c = text.matches(query).count();
        return (text.replace(query, replacement), c);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut count = 0;
    for (i, _) in lower.match_indices(&q) {
        out.push_str(&text[last..i]);
        out.push_str(replacement);
        last = i + q.len();
        count += 1;
    }
    out.push_str(&text[last..]);
    (out, count)
}

// ----------------------------------------------------------------- drawing

fn editor_body(ui: &mut Ui, doc: &mut Doc, tab_id: u64, font_size: f32, saving: bool) -> BodyAction {
    let mut action = BodyAction { save: false };
    let id = Id::unique(("editor", tab_id));
    let font = mono(font_size);
    let (char_w, line_h) = ui.fonts_mut(|f| (f.glyph_width(&font, 'M'), (font_size * 1.55).round()));
    let lines = doc.rope.len_lines();
    let digits = lines.to_string().len().max(3);
    let gutter = digits as f32 * char_w + 28.0;
    let focused = ui.memory(|m| m.has_focus(id));

    // Shortcuts that work whenever this editor is focused (or the find bar is).
    let find_focused = ui.memory(|m| m.focused().map(|f| f == Id::unique(("find", tab_id)) || f == Id::unique(("replace", tab_id)) || f == Id::unique(("goto", tab_id))).unwrap_or(false));
    if focused || find_focused {
        if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::S)) && !saving {
            action.save = true;
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F)) {
            doc.find.open = true;
            doc.find.focus = true;
            let sel = doc.selected_text();
            if !sel.is_empty() && !sel.contains('\n') && sel.len() < 200 {
                doc.find.query = sel;
            }
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::H)) {
            doc.find.open = true;
            doc.find.replace_open = true;
            doc.find.focus = true;
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::G)) {
            doc.goto = Some(String::new());
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F3)) {
            doc.find_next(true);
        }
        if ui.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::F3)) {
            doc.find_next(false);
        }
    }

    // Find / replace / go to bar
    if doc.find.open || doc.goto.is_some() {
        Frame::new().fill(SURFACE_2).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
            if let Some(goto) = &mut doc.goto {
                let mut close = false;
                let mut jump = None;
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Go to line").color(TEXT_3));
                    let r = ui.add(egui::TextEdit::singleline(goto).id(Id::unique(("goto", tab_id))).desired_width(120.0).background_color(BG).hint_text(format!("1 – {lines}")));
                    r.request_focus();
                    if ui.input(|i| i.key_pressed(Key::Enter)) {
                        jump = goto.trim().parse::<usize>().ok();
                        close = true;
                    }
                    if ui.input(|i| i.key_pressed(Key::Escape)) || w::icon_button(ui, Icon::X, "Close").clicked() {
                        close = true;
                    }
                });
                if let Some(n) = jump {
                    let line = n.saturating_sub(1).min(lines - 1);
                    let at = doc.rope.line_to_char(line);
                    doc.sel = Sel::caret(at);
                    doc.scroll_to_cursor = true;
                }
                if close {
                    doc.goto = None;
                    ui.memory_mut(|m| m.request_focus(id));
                }
            }
            if doc.find.open {
                doc.count_matches();
                let mut close = false;
                ui.horizontal(|ui| {
                    let r = ui.add(egui::TextEdit::singleline(&mut doc.find.query).id(Id::unique(("find", tab_id))).desired_width(240.0).background_color(BG).hint_text("Find"));
                    if doc.find.focus {
                        r.request_focus();
                        doc.find.focus = false;
                    }
                    if r.has_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        let back = ui.input(|i| i.modifiers.shift);
                        doc.find_next(!back);
                    }
                    let count = match doc.find.count {
                        Some(0) => "No results".to_owned(),
                        Some(n) => format!("{} found", fmt::number(n as u64)),
                        None => String::new(),
                    };
                    ui.label(RichText::new(count).size(12.0).color(TEXT_3));
                    let r = ui.selectable_label(doc.find.case, RichText::new("Aa").font(mono(12.0)));
                    if r.on_hover_text("Match case").clicked() {
                        doc.find.case = !doc.find.case;
                    }
                    if w::icon_button(ui, Icon::ChevronLeft, "Previous (Shift+F3)").clicked() {
                        doc.find_next(false);
                    }
                    if w::icon_button(ui, Icon::ChevronRight, "Next (F3)").clicked() {
                        doc.find_next(true);
                    }
                    if doc.readonly.is_none() && w::icon_button(ui, Icon::Pencil, &format!("Replace ({}+H)", fmt::MOD)).clicked() {
                        doc.find.replace_open = !doc.find.replace_open;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if w::icon_button(ui, Icon::X, "Close (Esc)").clicked() {
                            close = true;
                        }
                    });
                });
                if doc.find.replace_open && doc.readonly.is_none() {
                    ui.horizontal(|ui| {
                        let r = ui.add(egui::TextEdit::singleline(&mut doc.find.replacement).id(Id::unique(("replace", tab_id))).desired_width(240.0).background_color(BG).hint_text("Replace with"));
                        if r.has_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                            doc.replace_one();
                        }
                        if w::button(ui, Kind::Secondary, None, "Replace").clicked() {
                            doc.replace_one();
                        }
                        if w::button(ui, Kind::Secondary, None, "Replace all").clicked() {
                            doc.replace_all();
                        }
                    });
                }
                if close || (find_focused && ui.input(|i| i.key_pressed(Key::Escape))) {
                    doc.find.open = false;
                    ui.memory_mut(|m| m.request_focus(id));
                }
            }
        });
    }

    // The status line plus the gap egui puts between it and the text.
    let status_h = 24.0 + ui.spacing().item_spacing.y;
    let avail = ui.available_size() - vec2(0.0, status_h);
    let content_w = gutter + (doc.max_cols as f32 + 8.0) * char_w;
    let content_h = lines as f32 * line_h + avail.y * 0.5;

    let mut scroll = ScrollArea::both().id_salt(("editor-scroll", tab_id)).auto_shrink([false, false]).max_height(avail.y);
    if doc.scroll_to_cursor {
        // Compute the cursor's spot and scroll just enough to show it.
        let (line, col) = doc.pos(doc.sel.head);
        let vcol = doc.visual_col(line, col);
        let state = egui::scroll_area::State::load(ui.ctx(), ui.scope_id().with(("editor-scroll", tab_id)));
        let _ = state;
        let y = line as f32 * line_h;
        let x = gutter + vcol as f32 * char_w;
        let offset = ui.ctx().data(|d| d.get_temp::<Vec2Off>(id)).unwrap_or_default();
        let mut off = egui::vec2(offset.x, offset.y);
        let view_h = avail.y;
        let view_w = avail.x;
        if y < off.y {
            off.y = (y - line_h * 2.0).max(0.0);
        } else if y + line_h > off.y + view_h {
            off.y = y + line_h * 3.0 - view_h;
        }
        if x < off.x + gutter {
            off.x = (x - gutter - char_w * 8.0).max(0.0);
        } else if x + char_w > off.x + view_w {
            off.x = x + char_w * 8.0 - view_w;
        }
        scroll = scroll.scroll_offset(off);
        doc.scroll_to_cursor = false;
    }

    let output = scroll.show_viewport(ui, |ui, viewport| {
        ui.set_min_size(vec2(content_w.max(avail.x), content_h));
        let origin = ui.min_rect().min;
        let content_rect = Rect::from_min_size(origin, vec2(content_w.max(avail.x), content_h));
        let response = ui.interact(content_rect, id, Sense::click_and_drag());
        if response.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::Text);
        }
        if response.clicked() || response.drag_started() {
            response.request_focus();
        }
        if response.has_focus() {
            ui.memory_mut(|m| m.set_focus_lock_filter(id, EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: false }));
        }

        let clip = ui.clip_rect();
        let first = (viewport.min.y / line_h).floor().max(0.0) as usize;
        let last = ((viewport.max.y / line_h).ceil() as usize + 1).min(lines);
        let text_left = origin.x + gutter;

        // Mouse → caret
        let point_to_idx = |doc: &Doc, pos: Pos2| -> usize {
            let line = (((pos.y - origin.y) / line_h).floor().max(0.0) as usize).min(lines - 1);
            let vcol = ((pos.x - text_left) / char_w).round().max(0.0) as usize;
            let col = doc.col_for_visual(line, vcol);
            doc.idx(line, col)
        };
        if let Some(pos) = response.interact_pointer_pos() {
            let extend = ui.input(|i| i.modifiers.shift);
            if response.double_clicked() {
                let at = point_to_idx(doc, pos);
                doc.select_word(at);
            } else if response.triple_clicked() {
                let line = doc.rope.char_to_line(point_to_idx(doc, pos));
                let a = doc.rope.line_to_char(line);
                let b = if line + 1 < lines { doc.rope.line_to_char(line + 1) } else { doc.rope.len_chars() };
                doc.sel = Sel { anchor: a, head: b };
            } else if response.drag_started() || (response.clicked() && !response.double_clicked()) {
                let at = point_to_idx(doc, pos);
                doc.sel = if extend { Sel { anchor: doc.sel.anchor, head: at } } else { Sel::caret(at) };
                doc.desired_col = None;
                doc.dragging = response.drag_started();
            } else if response.dragged() && doc.dragging {
                let at = point_to_idx(doc, pos);
                doc.sel.head = at;
                // Scroll while dragging near the edges.
                if pos.y > clip.bottom() - 10.0 || pos.y < clip.top() + 10.0 || pos.x > clip.right() - 10.0 {
                    doc.scroll_to_cursor = true;
                }
            }
        }
        if response.drag_stopped() {
            doc.dragging = false;
        }

        if response.has_focus() {
            handle_keys(ui, doc, &mut action, saving);
        }

        let painter = ui.painter().with_clip_rect(clip);
        let text_clip = Rect::from_min_max(Pos2::new(clip.left() + gutter, clip.top()), clip.max);
        let text_painter = painter.with_clip_rect(text_clip);
        let (sa, sb) = doc.sel.range();
        let caret_line = doc.rope.char_to_line(doc.sel.head);
        let vis_start_col = ((viewport.min.x - gutter).max(0.0) / char_w).floor() as usize;
        let vis_cols = (viewport.width() / char_w).ceil() as usize + 2;
        let query_lower = doc.find.query.to_lowercase();
        let highlight_query = doc.find.open && !doc.find.query.is_empty();

        for line in first..last {
            let y = origin.y + line as f32 * line_h;
            let row = Rect::from_min_size(Pos2::new(clip.left(), y), vec2(clip.width(), line_h));
            if line == caret_line && sa == sb {
                painter.rect_filled(row, 0.0, alpha(SURFACE_2, 200));
            }
            let text = doc.line_text(line);
            // Expand tabs into the visible window only.
            let mut display = String::new();
            let mut v = 0usize;
            let mut char_vcols: Vec<usize> = Vec::new();
            let long = text.len() > 4000;
            for c in text.chars() {
                char_vcols.push(v);
                let w = if c == '\t' { TAB - v % TAB } else { 1 };
                if !long || (v + w > vis_start_col && v < vis_start_col + vis_cols) {
                    if c == '\t' {
                        for _ in 0..w {
                            display.push(' ');
                        }
                    } else {
                        display.push(c);
                    }
                }
                v += w;
                if long && v > vis_start_col + vis_cols {
                    break;
                }
            }
            let first_vcol = if long { vis_start_col.saturating_sub(0).min(v) } else { 0 };
            let first_vcol = if long { char_vcols.iter().find(|&&cv| cv + 1 > vis_start_col).copied().unwrap_or(first_vcol) } else { 0 };

            // Selection on this line.
            let line_start = doc.rope.line_to_char(line);
            let line_len = doc.line_len(line);
            if sb > sa && sa <= line_start + line_len && sb >= line_start {
                let a = sa.max(line_start) - line_start;
                let b = (sb.min(line_start + line_len)) - line_start;
                let va = doc.visual_col(line, a);
                let vb = doc.visual_col(line, b);
                let extra = if sb > line_start + line_len { 0.6 } else { 0.0 };
                let r = Rect::from_min_max(Pos2::new(text_left + va as f32 * char_w, y), Pos2::new(text_left + (vb as f32 + extra) * char_w, y + line_h));
                text_painter.rect_filled(r, 2.0, alpha(ACCENT, 70));
            }
            // Search hits.
            if highlight_query && !long {
                let hay = if doc.find.case { text.clone() } else { text.to_lowercase() };
                let needle = if doc.find.case { doc.find.query.clone() } else { query_lower.clone() };
                if hay.len() == text.len() {
                    for (byte, _) in hay.match_indices(&needle) {
                        let c = text[..byte].chars().count();
                        let va = doc.visual_col(line, c);
                        let vb = doc.visual_col(line, c + needle.chars().count());
                        let r = Rect::from_min_max(Pos2::new(text_left + va as f32 * char_w, y + 1.0), Pos2::new(text_left + vb as f32 * char_w, y + line_h - 1.0));
                        text_painter.rect_filled(r, 2.0, alpha(WARN, 50));
                    }
                }
            }

            if !display.is_empty() {
                let job = highlight(&display, doc.lang, &font);
                let galley = ui.painter().layout_job(job);
                let ty = y + (line_h - galley.size().y) / 2.0;
                text_painter.galley(Pos2::new(text_left + first_vcol as f32 * char_w, ty), galley, TEXT);
            }
        }

        // Caret
        if response.has_focus() {
            let (line, col) = doc.pos(doc.sel.head);
            if line >= first && line < last {
                let x = text_left + doc.visual_col(line, col) as f32 * char_w;
                let y = origin.y + line as f32 * line_h;
                let blink = (ui.input(|i| i.time) * 1.6).fract() < 0.6;
                if blink {
                    text_painter.vline(x, y + 2.0..=y + line_h - 2.0, Stroke::new(2.0, ACCENT_HOVER));
                }
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(400));
            }
        }

        // Gutter, drawn last so it stays fixed while scrolling sideways.
        let gutter_rect = Rect::from_min_max(clip.min, Pos2::new(clip.left() + gutter - 8.0, clip.bottom()));
        painter.rect_filled(gutter_rect.with_max_x(clip.left() + gutter), 0.0, SURFACE_1);
        for line in first..last {
            let y = origin.y + line as f32 * line_h;
            let color = if line == caret_line { TEXT_2 } else { TEXT_4 };
            painter.text(Pos2::new(gutter_rect.right() - 4.0, y + line_h / 2.0), Align2::RIGHT_CENTER, (line + 1).to_string(), mono(font_size - 1.0), color);
        }
    });
    ui.ctx().data_mut(|d| d.insert_temp(id, Vec2Off { x: output.state.unclamped_offset().x, y: output.state.unclamped_offset().y }));
    action
}

#[derive(Clone, Copy, Default)]
struct Vec2Off {
    x: f32,
    y: f32,
}

fn handle_keys(ui: &mut Ui, doc: &mut Doc, action: &mut BodyAction, saving: bool) {
    let events = ui.input(|i| i.events.clone());
    let page = 30isize;
    let editable = doc.readonly.is_none();
    for event in events {
        match event {
            Event::Text(text) if editable => {
                // Auto-close nothing; keep typing predictable.
                doc.insert(&text, true);
            }
            Event::Paste(text) if editable => {
                let text = if doc.crlf { text.replace("\r\n", "\n").replace('\n', "\r\n") } else { text.replace("\r\n", "\n") };
                doc.insert(&text, false);
            }
            Event::Copy => {
                let text = doc.selected_text();
                if text.is_empty() {
                    // Copy the whole line, like most editors.
                    let line = doc.rope.char_to_line(doc.sel.head);
                    ui.ctx().copy_text(doc.rope.line(line).to_string());
                } else {
                    ui.ctx().copy_text(text);
                }
            }
            Event::Cut if editable => {
                if doc.sel.is_empty() {
                    let line = doc.rope.char_to_line(doc.sel.head);
                    let a = doc.rope.line_to_char(line);
                    let b = if line + 1 < doc.rope.len_lines() { doc.rope.line_to_char(line + 1) } else { doc.rope.len_chars() };
                    doc.sel = Sel { anchor: a, head: b };
                }
                ui.ctx().copy_text(doc.selected_text());
                doc.insert("", false);
            }
            Event::Key { key, pressed: true, modifiers: m, .. } => {
                let shift = m.shift;
                let cmd = m.command || m.ctrl;
                match key {
                    Key::ArrowLeft => {
                        let to = if cmd {
                            doc.word_boundary(doc.sel.head, false)
                        } else if !shift && !doc.sel.is_empty() {
                            doc.sel.range().0
                        } else {
                            doc.sel.head.saturating_sub(1)
                        };
                        doc.move_to(to, shift);
                        doc.desired_col = None;
                    }
                    Key::ArrowRight => {
                        let to = if cmd {
                            doc.word_boundary(doc.sel.head, true)
                        } else if !shift && !doc.sel.is_empty() {
                            doc.sel.range().1
                        } else {
                            doc.sel.head + 1
                        };
                        doc.move_to(to, shift);
                        doc.desired_col = None;
                    }
                    Key::ArrowUp if m.alt && editable => move_line(doc, -1),
                    Key::ArrowDown if m.alt && editable => move_line(doc, 1),
                    Key::ArrowUp => doc.vertical(-1, shift),
                    Key::ArrowDown => doc.vertical(1, shift),
                    Key::PageUp => doc.vertical(-page, shift),
                    Key::PageDown => doc.vertical(page, shift),
                    Key::Home => {
                        if cmd {
                            doc.move_to(0, shift);
                        } else {
                            let (line, col) = doc.pos(doc.sel.head);
                            let text = doc.line_text(line);
                            let indent = text.chars().take_while(|c| c.is_whitespace()).count();
                            let to = if col == indent { 0 } else { indent };
                            doc.move_to(doc.idx(line, to), shift);
                        }
                        doc.desired_col = None;
                    }
                    Key::End => {
                        if cmd {
                            doc.move_to(doc.rope.len_chars(), shift);
                        } else {
                            let line = doc.rope.char_to_line(doc.sel.head);
                            doc.move_to(doc.idx(line, doc.line_len(line)), shift);
                        }
                        doc.desired_col = None;
                    }
                    Key::A if cmd => {
                        doc.sel = Sel { anchor: 0, head: doc.rope.len_chars() };
                    }
                    Key::Z if cmd && shift && editable => doc.redo(),
                    Key::Z if cmd && editable => doc.undo(),
                    Key::Y if cmd && editable => doc.redo(),
                    Key::S if cmd => {
                        if !saving {
                            action.save = true;
                        }
                    }
                    Key::D if cmd && editable => {
                        let line = doc.rope.char_to_line(doc.sel.head);
                        let text = doc.line_text(line);
                        let end = doc.idx(line, doc.line_len(line));
                        let nl = doc.newline();
                        let insert = format!("{nl}{text}");
                        let head = doc.sel.head + insert.chars().count();
                        doc.apply(end, 0, &insert, Sel::caret(head), false);
                    }
                    Key::Slash if cmd && editable => doc.toggle_comment(),
                    Key::Backspace if editable => {
                        if doc.sel.is_empty() {
                            let head = doc.sel.head;
                            if head > 0 {
                                let from = if cmd { doc.word_boundary(head, false) } else { head - 1 };
                                // Remove "\r\n" as one.
                                let from = if !cmd && from > 0 && doc.rope.char(from) == '\n' && doc.rope.char(from - 1) == '\r' { from - 1 } else { from };
                                doc.apply(from, head - from, "", Sel::caret(from), false);
                            }
                        } else {
                            doc.insert("", false);
                        }
                    }
                    Key::Delete if editable => {
                        if doc.sel.is_empty() {
                            let head = doc.sel.head;
                            let len = doc.rope.len_chars();
                            if head < len {
                                let to = if cmd { doc.word_boundary(head, true) } else if doc.rope.char(head) == '\r' && head + 1 < len { head + 2 } else { head + 1 };
                                doc.apply(head, to - head, "", Sel::caret(head), false);
                            }
                        } else {
                            doc.insert("", false);
                        }
                    }
                    Key::Enter if editable => {
                        let line = doc.rope.char_to_line(doc.sel.head);
                        let text = doc.line_text(line);
                        let mut indent: String = text.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
                        let trimmed = text.trim_end();
                        if trimmed.ends_with('{') || trimmed.ends_with(':') || trimmed.ends_with('(') || trimmed.ends_with('[') {
                            indent.push_str(&" ".repeat(TAB));
                        }
                        let nl = doc.newline();
                        doc.insert(&format!("{nl}{indent}"), false);
                    }
                    Key::Tab if editable => {
                        let (a, b) = doc.sel.range();
                        if shift || (a != b && doc.rope.char_to_line(a) != doc.rope.char_to_line(b)) {
                            doc.indent(shift);
                        } else {
                            let (line, col) = doc.pos(doc.sel.head);
                            let v = doc.visual_col(line, col);
                            let spaces = TAB - v % TAB;
                            doc.insert(&" ".repeat(spaces), false);
                        }
                    }
                    Key::Escape => {
                        if doc.find.open {
                            doc.find.open = false;
                        } else {
                            doc.sel = Sel::caret(doc.sel.head);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn move_line(doc: &mut Doc, dir: isize) {
    let (first, last) = doc.line_range_of_selection();
    let lines = doc.rope.len_lines();
    if (dir < 0 && first == 0) || (dir > 0 && last + 1 >= lines) {
        return;
    }
    let nl = doc.newline();
    let block: Vec<String> = (first..=last).map(|l| doc.line_text(l)).collect();
    let (start_line, end_line) = if dir < 0 { (first - 1, last) } else { (first, last + 1) };
    let other = doc.line_text(if dir < 0 { first - 1 } else { last + 1 });
    let mut out: Vec<String> = Vec::new();
    if dir < 0 {
        out.extend(block.iter().cloned());
        out.push(other);
    } else {
        out.push(other);
        out.extend(block.iter().cloned());
    }
    let start = doc.rope.line_to_char(start_line);
    let end = doc.idx(end_line, doc.line_len(end_line));
    let joined = out.join(nl);
    let (_, col) = doc.pos(doc.sel.head);
    let new_line = (doc.rope.char_to_line(doc.sel.head) as isize + dir) as usize;
    doc.apply(start, end - start, &joined, Sel::caret(0), false);
    let at = doc.idx(new_line, col);
    doc.sel = Sel::caret(at);
}

// --------------------------------------------------------------- highlighting

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Plain,
    Shell,
    Python,
    Js,
    Rust,
    Go,
    C,
    Php,
    Json,
    Yaml,
    Toml,
    Ini,
    Nginx,
    Html,
    Css,
    Sql,
    Docker,
    Markdown,
    Log,
}

impl Lang {
    fn detect(path: &str) -> Lang {
        let name = file_name(path).to_lowercase();
        let ext = name.rsplit('.').next().unwrap_or("");
        if name == "dockerfile" || name.starts_with("dockerfile.") {
            return Lang::Docker;
        }
        if name.starts_with(".env") || name == ".bashrc" || name == ".profile" || name == ".zshrc" || name == ".bash_profile" {
            return Lang::Shell;
        }
        if path.contains("/nginx/") || path.contains("/apache2/") || name == "nginx.conf" {
            return Lang::Nginx;
        }
        match ext {
            "sh" | "bash" | "zsh" | "ksh" => Lang::Shell,
            "py" | "pyw" => Lang::Python,
            "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "vue" | "svelte" => Lang::Js,
            "rs" => Lang::Rust,
            "go" => Lang::Go,
            "c" | "h" | "cpp" | "hpp" | "cc" | "java" | "cs" | "kt" | "swift" => Lang::C,
            "php" => Lang::Php,
            "json" | "jsonc" => Lang::Json,
            "yml" | "yaml" => Lang::Yaml,
            "toml" => Lang::Toml,
            "ini" | "cfg" | "conf" | "cnf" | "service" | "timer" | "socket" | "properties" => Lang::Ini,
            "html" | "htm" | "xml" | "svg" => Lang::Html,
            "css" | "scss" | "less" => Lang::Css,
            "sql" => Lang::Sql,
            "md" | "markdown" => Lang::Markdown,
            "log" => Lang::Log,
            _ => Lang::Plain,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Lang::Plain => "Plain text",
            Lang::Shell => "Shell",
            Lang::Python => "Python",
            Lang::Js => "JavaScript",
            Lang::Rust => "Rust",
            Lang::Go => "Go",
            Lang::C => "C-like",
            Lang::Php => "PHP",
            Lang::Json => "JSON",
            Lang::Yaml => "YAML",
            Lang::Toml => "TOML",
            Lang::Ini => "Config",
            Lang::Nginx => "Nginx",
            Lang::Html => "HTML/XML",
            Lang::Css => "CSS",
            Lang::Sql => "SQL",
            Lang::Docker => "Dockerfile",
            Lang::Markdown => "Markdown",
            Lang::Log => "Log",
        }
    }

    fn comment(self) -> Option<&'static str> {
        match self {
            Lang::Shell | Lang::Python | Lang::Yaml | Lang::Toml | Lang::Nginx | Lang::Docker | Lang::Ini => Some("#"),
            Lang::Js | Lang::Rust | Lang::Go | Lang::C | Lang::Php | Lang::Css => Some("//"),
            Lang::Sql => Some("--"),
            _ => None,
        }
    }

    fn keywords(self) -> &'static [&'static str] {
        match self {
            Lang::Shell => &["if", "then", "else", "elif", "fi", "for", "while", "do", "done", "case", "esac", "in", "function", "return", "export", "local", "readonly", "set", "source", "echo", "exit", "sudo", "cd"],
            Lang::Python => &["def", "class", "if", "elif", "else", "for", "while", "return", "import", "from", "as", "with", "try", "except", "finally", "raise", "lambda", "yield", "pass", "break", "continue", "and", "or", "not", "in", "is", "None", "True", "False", "async", "await", "self"],
            Lang::Js => &[
                "const", "let", "var", "function", "return", "if", "else", "for", "while", "do", "switch", "case", "break", "continue", "new", "class", "extends", "import", "export", "from", "default", "async", "await", "try", "catch", "finally", "throw", "typeof", "instanceof", "this", "null", "undefined", "true", "false", "interface", "type", "enum", "of", "in",
            ],
            Lang::Rust => &["fn", "let", "mut", "pub", "use", "mod", "struct", "enum", "impl", "trait", "for", "while", "loop", "if", "else", "match", "return", "self", "Self", "crate", "super", "async", "await", "move", "ref", "where", "const", "static", "true", "false", "as", "in", "dyn", "unsafe", "type"],
            Lang::Go => &["func", "package", "import", "var", "const", "type", "struct", "interface", "return", "if", "else", "for", "range", "switch", "case", "default", "go", "defer", "chan", "map", "nil", "true", "false", "select", "break", "continue"],
            Lang::C => &["int", "char", "void", "return", "if", "else", "for", "while", "do", "switch", "case", "break", "continue", "struct", "class", "public", "private", "protected", "static", "const", "new", "delete", "true", "false", "null", "nullptr", "namespace", "using", "include", "define", "import", "package", "final", "var"],
            Lang::Php => &["function", "return", "if", "else", "elseif", "foreach", "for", "while", "echo", "class", "public", "private", "protected", "static", "new", "use", "namespace", "array", "null", "true", "false", "require", "include", "as"],
            Lang::Sql => &[
                "select", "from", "where", "insert", "into", "values", "update", "set", "delete", "create", "table", "drop", "alter", "index", "join", "left", "right", "inner", "outer", "on", "and", "or", "not", "null", "primary", "key", "order", "by", "group", "having", "limit", "as", "SELECT", "FROM", "WHERE", "INSERT", "INTO", "VALUES",
                "UPDATE", "SET", "DELETE", "CREATE", "TABLE", "DROP", "ALTER", "JOIN", "ON", "AND", "OR", "NOT", "NULL", "ORDER", "BY", "GROUP", "LIMIT", "AS",
            ],
            Lang::Docker => &["FROM", "RUN", "CMD", "COPY", "ADD", "ENV", "EXPOSE", "WORKDIR", "ENTRYPOINT", "ARG", "USER", "VOLUME", "LABEL", "HEALTHCHECK", "AS"],
            Lang::Nginx => &["server", "location", "listen", "server_name", "root", "index", "proxy_pass", "include", "return", "rewrite", "upstream", "http", "events", "ssl_certificate", "ssl_certificate_key", "try_files", "if", "set"],
            Lang::Json | Lang::Yaml | Lang::Toml => &["true", "false", "null", "yes", "no", "on", "off"],
            _ => &[],
        }
    }
}

const C_TEXT: Color32 = Color32::from_rgb(0xe4, 0xe7, 0xec);
const C_KEYWORD: Color32 = Color32::from_rgb(0xc4, 0xb5, 0xfd);
const C_STRING: Color32 = Color32::from_rgb(0x86, 0xef, 0xac);
const C_NUMBER: Color32 = Color32::from_rgb(0xfd, 0xba, 0x74);
const C_COMMENT: Color32 = Color32::from_rgb(0x5f, 0x67, 0x78);
const C_TYPE: Color32 = Color32::from_rgb(0x93, 0xc5, 0xfd);
const C_KEY: Color32 = Color32::from_rgb(0x7d, 0xd3, 0xfc);
const C_PUNCT: Color32 = Color32::from_rgb(0x9a, 0xa1, 0xae);

/// Colours one line. Line-based on purpose: it costs nothing for files of any size.
fn highlight(text: &str, lang: Lang, font: &egui::FontId) -> LayoutJob {
    let mut job = LayoutJob::default();
    let push = |job: &mut LayoutJob, s: &str, color: Color32| {
        if !s.is_empty() {
            job.append(s, 0.0, TextFormat { font_id: font.clone(), color, ..Default::default() });
        }
    };
    if lang == Lang::Plain {
        push(&mut job, text, C_TEXT);
        return job;
    }
    if lang == Lang::Log {
        let lower = text.to_lowercase();
        let color = if lower.contains("error") || lower.contains("fatal") || lower.contains("fail") {
            DANGER
        } else if lower.contains("warn") {
            WARN
        } else {
            C_TEXT
        };
        push(&mut job, text, color);
        return job;
    }
    if lang == Lang::Markdown {
        let t = text.trim_start();
        let color = if t.starts_with('#') {
            C_KEYWORD
        } else if t.starts_with("```") || t.starts_with("    ") {
            C_STRING
        } else if t.starts_with('>') {
            C_COMMENT
        } else {
            C_TEXT
        };
        push(&mut job, text, color);
        return job;
    }
    let comment = lang.comment();
    let keywords = lang.keywords();
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut buf = String::new();
    let starts_with = |i: usize, s: &str| -> bool {
        let mut k = i;
        for c in s.chars() {
            if k >= n || chars[k] != c {
                return false;
            }
            k += 1;
        }
        true
    };
    // Config files: `key = value` / `key: value` keys get their own colour.
    let key_end = if matches!(lang, Lang::Yaml | Lang::Toml | Lang::Ini | Lang::Json) {
        let t: String = chars.iter().collect();
        let trimmed = t.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with('[') {
            None
        } else {
            let sep = if lang == Lang::Yaml || lang == Lang::Json { t.find(':') } else { t.find('=') };
            sep.filter(|s| !t[..*s].contains(' ') || lang == Lang::Ini || lang == Lang::Json).map(|s| t[..s].chars().count())
        }
    } else {
        None
    };
    if lang == Lang::Ini || lang == Lang::Toml {
        let t = text.trim_start();
        if t.starts_with('[') {
            push(&mut job, text, C_TYPE);
            return job;
        }
        if t.starts_with(';') {
            push(&mut job, text, C_COMMENT);
            return job;
        }
    }
    while i < n {
        let c = chars[i];
        if let Some(tok) = comment {
            if starts_with(i, tok) && (tok != "#" || i == 0 || chars[i - 1].is_whitespace()) {
                push(&mut job, &buf, C_TEXT);
                buf.clear();
                let rest: String = chars[i..].iter().collect();
                push(&mut job, &rest, C_COMMENT);
                return job;
            }
        }
        if lang == Lang::Html && c == '<' {
            push(&mut job, &buf, C_TEXT);
            buf.clear();
            let mut j = i;
            while j < n && chars[j] != '>' {
                j += 1;
            }
            let tag: String = chars[i..(j + 1).min(n)].iter().collect();
            push(&mut job, &tag, if tag.starts_with("<!--") { C_COMMENT } else { C_KEYWORD });
            i = j + 1;
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            push(&mut job, &buf, C_TEXT);
            buf.clear();
            let mut j = i + 1;
            while j < n && chars[j] != c {
                if chars[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            let s: String = chars[i..(j + 1).min(n)].iter().collect();
            let in_key = key_end.map(|k| i < k).unwrap_or(false);
            push(&mut job, &s, if in_key { C_KEY } else { C_STRING });
            i = j + 1;
            continue;
        }
        if c.is_ascii_digit() && (i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_')) {
            push(&mut job, &buf, C_TEXT);
            buf.clear();
            let mut j = i;
            while j < n && (chars[j].is_ascii_alphanumeric() || chars[j] == '.' || chars[j] == '_') {
                j += 1;
            }
            let s: String = chars[i..j].iter().collect();
            push(&mut job, &s, C_NUMBER);
            i = j;
            continue;
        }
        if c.is_alphabetic() || c == '_' || c == '$' || (lang == Lang::Css && c == '-') {
            push(&mut job, &buf, C_TEXT);
            buf.clear();
            let mut j = i;
            while j < n && (chars[j].is_alphanumeric() || chars[j] == '_' || chars[j] == '$' || ((lang == Lang::Css || lang == Lang::Nginx || lang == Lang::Yaml) && chars[j] == '-')) {
                j += 1;
            }
            let word: String = chars[i..j].iter().collect();
            let color = if key_end.map(|k| i < k).unwrap_or(false) {
                C_KEY
            } else if keywords.contains(&word.as_str()) {
                C_KEYWORD
            } else if word.starts_with('$') {
                C_KEY
            } else if word.chars().next().map(|f| f.is_uppercase()).unwrap_or(false) && word.len() > 1 && matches!(lang, Lang::Rust | Lang::Js | Lang::Go | Lang::C | Lang::Php | Lang::Python) {
                C_TYPE
            } else if j < n && chars[j] == '(' {
                C_TYPE
            } else {
                C_TEXT
            };
            push(&mut job, &word, color);
            i = j;
            continue;
        }
        if "{}[]();,:=<>+-*/!&|.".contains(c) {
            push(&mut job, &buf, C_TEXT);
            buf.clear();
            push(&mut job, &c.to_string(), C_PUNCT);
            i += 1;
            continue;
        }
        buf.push(c);
        i += 1;
    }
    push(&mut job, &buf, C_TEXT);
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Doc {
        Doc {
            rope: Rope::from_str(text),
            crlf: false,
            readonly: None,
            admin_only: false,
            via_admin: false,
            mtime: None,
            size: 0,
            max_cols: 0,
            sel: Sel::caret(0),
            desired_col: None,
            undo: vec![],
            redo: vec![],
            rev: 0,
            saved_rev: 0,
            scroll_to_cursor: false,
            lang: Lang::Plain,
            find: Find::default(),
            goto: None,
            revealed: true,
            dragging: false,
        }
    }

    #[test]
    fn typing_and_undo() {
        let mut d = doc("hello\nworld");
        d.sel = Sel::caret(5);
        d.insert("!", true);
        d.insert("!", true);
        assert_eq!(d.rope.to_string(), "hello!!\nworld");
        d.undo();
        assert_eq!(d.rope.to_string(), "hello\nworld");
        d.redo();
        assert_eq!(d.rope.to_string(), "hello!!\nworld");
    }

    #[test]
    fn find_wraps() {
        let mut d = doc("one two\nthree two\n");
        d.find.query = "two".into();
        assert!(d.find_next(true));
        assert_eq!(d.sel.range(), (4, 7));
        assert!(d.find_next(true));
        assert_eq!(d.selected_text(), "two");
        assert_eq!(d.rope.char_to_line(d.sel.head), 1);
        assert!(d.find_next(true));
        assert_eq!(d.sel.range(), (4, 7));
    }

    #[test]
    fn replace_all_case_insensitive() {
        let mut d = doc("Foo foo FOO");
        d.find.query = "foo".into();
        d.find.replacement = "bar".into();
        assert_eq!(d.replace_all(), 3);
        assert_eq!(d.rope.to_string(), "bar bar bar");
    }

    #[test]
    fn tabs_map_to_columns() {
        let d = doc("\tab");
        assert_eq!(d.visual_col(0, 1), 4);
        assert_eq!(d.col_for_visual(0, 4), 1);
        assert_eq!(d.col_for_visual(0, 1), 0);
    }

    #[test]
    fn comment_toggle() {
        let mut d = doc("a\n  b\n");
        d.lang = Lang::Shell;
        d.sel = Sel { anchor: 0, head: 5 };
        d.toggle_comment();
        assert_eq!(d.rope.to_string(), "# a\n  # b\n");
        d.sel = Sel { anchor: 0, head: 9 };
        d.toggle_comment();
        assert_eq!(d.rope.to_string(), "a\n  b\n");
    }

    #[test]
    fn sensitive_names() {
        assert!(is_sensitive("/srv/app/.env.production"));
        assert!(is_sensitive("/root/.ssh/id_ed25519"));
        assert!(!is_sensitive("/etc/nginx/nginx.conf"));
    }
}
