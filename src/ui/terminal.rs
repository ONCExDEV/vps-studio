//! The terminal: Alacritty's terminal engine for parsing and the grid, drawn
//! natively. Tabs, scrollback, selection, copy and paste, and mouse reporting
//! for programs like htop and mc.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use alacritty_terminal::event::{Event as TermEvent, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, TermMode};
use alacritty_terminal::vte::ansi::{Color as AColor, NamedColor, Processor, Rgb};
use alacritty_terminal::Term;
use egui::{vec2, Align2, Color32, CursorIcon, Event, EventFilter, Frame, Id, Key, Margin, Modifiers, PointerButton, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui};
use parking_lot::Mutex;
use tokio::sync::mpsc::UnboundedSender;

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets as w;
use super::Ctx;
use crate::error::AppResult;
use crate::rt::{take, Task};
use crate::session::TerminalInput;

#[derive(Clone)]
struct Listener {
    input: Arc<Mutex<Option<UnboundedSender<TerminalInput>>>>,
    title: Arc<Mutex<Option<String>>>,
    clipboard: Arc<Mutex<Option<String>>>,
}

impl EventListener for Listener {
    fn send_event(&self, event: TermEvent) {
        match event {
            TermEvent::PtyWrite(text) => {
                if let Some(tx) = self.input.lock().as_ref() {
                    let _ = tx.send(TerminalInput::Data(text.into_bytes()));
                }
            }
            TermEvent::Title(t) => *self.title.lock() = Some(t),
            TermEvent::ResetTitle => *self.title.lock() = None,
            TermEvent::ClipboardStore(_, text) => *self.clipboard.lock() = Some(text),
            _ => {}
        }
    }
}

struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

struct Shared {
    term: Term<Listener>,
    parser: Processor,
}

pub struct Tab {
    id: u64,
    shared: Arc<Mutex<Shared>>,
    listener: Listener,
    input: Option<UnboundedSender<TerminalInput>>,
    opening: Option<Task<AppResult<UnboundedSender<TerminalInput>>>>,
    exited: Arc<AtomicBool>,
    error: Option<String>,
    cols: usize,
    rows: usize,
    pending_cd: Option<String>,
    selecting: bool,
    focus_requested: bool,
}

impl Tab {
    fn new(id: u64, cd: Option<String>) -> Self {
        let listener = Listener { input: Arc::new(Mutex::new(None)), title: Arc::new(Mutex::new(None)), clipboard: Arc::new(Mutex::new(None)) };
        let config = Config { scrolling_history: 10_000, ..Default::default() };
        let term = Term::new(config, &Size { cols: 100, rows: 30 }, listener.clone());
        Tab {
            id,
            shared: Arc::new(Mutex::new(Shared { term, parser: Processor::new() })),
            listener,
            input: None,
            opening: None,
            exited: Arc::new(AtomicBool::new(false)),
            error: None,
            cols: 0,
            rows: 0,
            pending_cd: cd,
            selecting: false,
            focus_requested: true,
        }
    }

    fn title(&self, index: usize) -> String {
        self.listener.title.lock().clone().filter(|t| !t.trim().is_empty()).unwrap_or_else(|| format!("Shell {}", index + 1))
    }

    fn send(&self, bytes: Vec<u8>) {
        if let Some(tx) = &self.input {
            let _ = tx.send(TerminalInput::Data(bytes));
        }
    }

    fn start(&mut self, ctx: &egui::Context, cx: &Ctx, cols: usize, rows: usize) {
        let session = cx.live.session.clone();
        let shared = self.shared.clone();
        let repaint = ctx.clone();
        let exited = self.exited.clone();
        let repaint2 = ctx.clone();
        let listener_input = self.listener.input.clone();
        self.opening = Some(Task::spawn(ctx, async move {
            let (_, tx) = session
                .open_terminal(
                    cols as u32,
                    rows as u32,
                    move |bytes| {
                        let mut s = shared.lock();
                        let Shared { term, parser } = &mut *s;
                        parser.advance(term, &bytes);
                        drop(s);
                        repaint.request_repaint();
                    },
                    move || {
                        exited.store(true, Ordering::Relaxed);
                        repaint2.request_repaint();
                    },
                )
                .await?;
            *listener_input.lock() = Some(tx.clone());
            Ok(tx)
        }));
    }
}

pub struct View {
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    font_size: f32,
}

impl Default for View {
    fn default() -> Self {
        View { tabs: Vec::new(), active: 0, next_id: 1, font_size: 13.5 }
    }
}

impl View {
    pub fn new_tab(&mut self) {
        self.tabs.push(Tab::new(self.next_id, None));
        self.next_id += 1;
        self.active = self.tabs.len() - 1;
    }

    pub fn open_at(&mut self, path: String) {
        self.tabs.push(Tab::new(self.next_id, Some(path)));
        self.next_id += 1;
        self.active = self.tabs.len() - 1;
    }

    fn widget_id(&self) -> Option<Id> {
        self.tabs.get(self.active).map(|t| Id::unique(("terminal", t.id)))
    }

    pub fn has_focus(&self, ctx: &egui::Context) -> bool {
        self.widget_id().map(|id| ctx.memory(|m| m.has_focus(id))).unwrap_or(false)
    }

    /// Keeps opening shells moving while another panel is shown.
    pub fn background(&mut self, _cx: &mut Ctx) {
        for tab in &mut self.tabs {
            if let Some(result) = take(&mut tab.opening) {
                match result {
                    Ok(tx) => tab.input = Some(tx),
                    Err(e) => tab.error = Some(e.to_string()),
                }
            }
        }
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        self.font_size = cx.settings().terminal_font_size.clamp(9.0, 28.0);
        if self.tabs.is_empty() {
            self.new_tab();
        }
        self.background(cx);
        // Drop tabs whose shell ended.
        let before = self.tabs.len();
        self.tabs.retain(|t| !t.exited.load(Ordering::Relaxed) || t.error.is_some());
        if self.tabs.len() != before {
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
            if self.tabs.is_empty() {
                self.new_tab();
            }
        }

        // Tab strip
        let mut close = None;
        Frame::new().fill(BG).inner_margin(Margin { left: 8, right: 8, top: 6, bottom: 0 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for i in 0..self.tabs.len() {
                    let title = self.tabs[i].title(i);
                    let selected = i == self.active;
                    let galley = ui.painter().layout_no_wrap(title.clone(), body(12.5), TEXT);
                    let width = (galley.size().x + 50.0).min(240.0);
                    let (rect, r) = ui.allocate_exact_size(vec2(width, 30.0), Sense::click());
                    let fill = if selected { TERM_BG } else if r.hovered() { SURFACE_1 } else { Color32::TRANSPARENT };
                    ui.painter().rect_filled(rect, egui::CornerRadius { nw: 6, ne: 6, sw: 0, se: 0 }, fill);
                    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 14.0, rect.center().y), vec2(13.0, 13.0)), Icon::Terminal, if selected { ACCENT_HOVER } else { TEXT_3 });
                    let text_rect = Rect::from_min_max(Pos2::new(rect.left() + 26.0, rect.top()), Pos2::new(rect.right() - 24.0, rect.bottom()));
                    w::clipped_text(ui, text_rect, &title, body(12.5), if selected { TEXT } else { TEXT_3 }, false);
                    let x_rect = Rect::from_center_size(Pos2::new(rect.right() - 13.0, rect.center().y), vec2(16.0, 16.0));
                    let xr = ui.interact(x_rect, Id::unique(("tclose", self.tabs[i].id)), Sense::click());
                    if r.hovered() || selected {
                        if xr.hovered() {
                            ui.painter().rect_filled(x_rect, 4.0, SURFACE_3);
                        }
                        icons::paint(ui.painter(), x_rect.shrink(3.5), Icon::X, TEXT_3);
                    }
                    if xr.clicked() {
                        close = Some(i);
                    } else if r.clicked() {
                        self.active = i;
                        self.tabs[i].focus_requested = true;
                    }
                }
                if w::icon_button(ui, Icon::Plus, "New shell").clicked() {
                    self.new_tab();
                }
            });
        });
        if let Some(i) = close {
            if let Some(tx) = &self.tabs[i].input {
                let _ = tx.send(TerminalInput::Close);
            }
            self.tabs.remove(i);
            if self.tabs.is_empty() {
                self.new_tab();
            }
            self.active = self.active.min(self.tabs.len() - 1);
        }

        let font = mono(self.font_size);
        let font_size = self.font_size;
        let tab = &mut self.tabs[self.active];
        Frame::new().fill(TERM_BG).inner_margin(Margin { left: 10, right: 4, top: 8, bottom: 4 }).show(ui, |ui| {
            let avail = ui.available_size();
            let (cell_w, cell_h) = ui.fonts_mut(|f| (f.glyph_width(&font, 'M'), (font_size * 1.32).round()));
            let cols = ((avail.x - 10.0) / cell_w).floor().max(10.0) as usize;
            let rows = (avail.y / cell_h).floor().max(4.0) as usize;

            if let Some(e) = &tab.error {
                w::error_box(ui, &format!("The shell could not be opened: {e}"));
                return;
            }
            if tab.input.is_none() && tab.opening.is_none() {
                tab.cols = cols;
                tab.rows = rows;
                tab.shared.lock().term.resize(Size { cols, rows });
                tab.start(ui.ctx(), cx, cols, rows);
            }
            if (cols != tab.cols || rows != tab.rows) && tab.input.is_some() {
                tab.cols = cols;
                tab.rows = rows;
                tab.shared.lock().term.resize(Size { cols, rows });
                if let Some(tx) = &tab.input {
                    let _ = tx.send(TerminalInput::Resize(cols as u32, rows as u32));
                }
            }
            if let (Some(path), Some(_)) = (&tab.pending_cd, &tab.input) {
                let cmd = format!("cd {}\r", crate::ssh::shell_quote(path));
                tab.send(cmd.into_bytes());
                tab.pending_cd = None;
            }

            let id = Id::unique(("terminal", tab.id));
            let (rect, _) = ui.allocate_exact_size(avail, Sense::hover());
            let response = ui.interact(rect, id, Sense::click_and_drag());
            if tab.focus_requested || response.clicked() || response.drag_started() {
                response.request_focus();
                tab.focus_requested = false;
            }
            let focused = response.has_focus();
            if focused {
                ui.memory_mut(|m| m.set_focus_lock_filter(id, EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true }));
            }
            if response.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::Text);
            }

            let origin = rect.min;
            let to_point = |pos: Pos2, display_offset: usize| -> (Point, Side) {
                let col = ((pos.x - origin.x) / cell_w).floor().clamp(0.0, (cols - 1) as f32) as usize;
                let row = ((pos.y - origin.y) / cell_h).floor().clamp(0.0, (rows - 1) as f32) as i32;
                let side = if (pos.x - origin.x) / cell_w - col as f32 > 0.5 { Side::Right } else { Side::Left };
                (Point::new(Line(row - display_offset as i32), Column(col)), side)
            };

            let mut out: Vec<u8> = Vec::new();
            {
                let mut shared = tab.shared.lock();
                let term = &mut shared.term;
                let mode = *term.mode();
                let mouse_mode = mode.intersects(TermMode::MOUSE_MODE) && !ui.input(|i| i.modifiers.shift);

                // Mouse: selection, or reporting to the program.
                if let Some(pos) = response.interact_pointer_pos() {
                    let offset = term.grid().display_offset();
                    let (point, side) = to_point(pos, offset);
                    if mouse_mode && mode.contains(TermMode::SGR_MOUSE) {
                        let col = point.column.0 + 1;
                        let line = (point.line.0 + offset as i32) + 1;
                        if response.drag_started() || response.clicked() {
                            out.extend(format!("\x1b[<0;{col};{line}M").bytes());
                        }
                        if response.clicked() || response.drag_stopped() {
                            out.extend(format!("\x1b[<0;{col};{line}m").bytes());
                        }
                    } else {
                        if response.drag_started_by(PointerButton::Primary) {
                            term.selection = Some(Selection::new(SelectionType::Simple, point, side));
                            tab.selecting = true;
                        } else if response.dragged_by(PointerButton::Primary) && tab.selecting {
                            if let Some(sel) = term.selection.as_mut() {
                                sel.update(point, side);
                            }
                        }
                        if response.double_clicked() {
                            let mut sel = Selection::new(SelectionType::Semantic, point, side);
                            sel.update(point, side);
                            term.selection = Some(sel);
                        } else if response.clicked() {
                            term.selection = None;
                        }
                    }
                }
                if response.drag_stopped() {
                    tab.selecting = false;
                    if let Some(text) = term.selection_to_string().filter(|t| !t.is_empty()) {
                        ui.ctx().copy_text(text);
                    }
                }
                if response.secondary_clicked() {
                    // Right click: copy the selection, or paste when there is none.
                    if let Some(text) = term.selection_to_string().filter(|t| !t.is_empty()) {
                        ui.ctx().copy_text(text);
                        term.selection = None;
                    } else {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                        response.request_focus();
                    }
                }

                // Scroll wheel.
                if response.hovered() {
                    let delta = ui.input(|i| i.smooth_scroll_delta.y);
                    if delta.abs() > 0.5 {
                        let lines = (delta / cell_h * 1.5).round() as i32;
                        if lines != 0 {
                            if mode.contains(TermMode::ALT_SCREEN) && !mouse_mode {
                                let seq = if lines > 0 { b"\x1bOA".as_slice() } else { b"\x1bOB".as_slice() };
                                for _ in 0..lines.abs().min(10) {
                                    out.extend_from_slice(seq);
                                }
                            } else if mouse_mode && mode.contains(TermMode::SGR_MOUSE) {
                                if let Some(pos) = response.hover_pos() {
                                    let (p, _) = to_point(pos, 0);
                                    let button = if lines > 0 { 64 } else { 65 };
                                    for _ in 0..lines.abs().min(10) {
                                        out.extend(format!("\x1b[<{button};{};{}M", p.column.0 + 1, p.line.0 + 1).bytes());
                                    }
                                }
                            } else {
                                term.scroll_display(Scroll::Delta(lines));
                            }
                        }
                    }
                }

                // Keyboard.
                if focused {
                    let events = ui.input(|i| i.events.clone());
                    for event in events {
                        match event {
                            Event::Text(text) => {
                                out.extend_from_slice(text.as_bytes());
                                term.scroll_display(Scroll::Bottom);
                            }
                            Event::Paste(text) => {
                                let text = text.replace("\r\n", "\r").replace('\n', "\r");
                                if mode.contains(TermMode::BRACKETED_PASTE) {
                                    out.extend_from_slice(b"\x1b[200~");
                                    out.extend(text.replace('\x1b', "").bytes());
                                    out.extend_from_slice(b"\x1b[201~");
                                } else {
                                    out.extend(text.bytes());
                                }
                                term.scroll_display(Scroll::Bottom);
                            }
                            Event::Copy => {
                                if let Some(text) = term.selection_to_string().filter(|t| !t.is_empty()) {
                                    ui.ctx().copy_text(text);
                                    term.selection = None;
                                } else if !cfg!(target_os = "macos") {
                                    // Ctrl+C with nothing selected interrupts, as in any terminal.
                                    // On macOS that is Cmd+C, which only copies.
                                    out.push(0x03);
                                }
                            }
                            Event::Cut if !cfg!(target_os = "macos") => out.push(0x18),
                            Event::Key { key, pressed: true, modifiers, .. } => {
                                if modifiers.ctrl && modifiers.shift && key == Key::C {
                                    if let Some(text) = term.selection_to_string() {
                                        ui.ctx().copy_text(text);
                                    }
                                    continue;
                                }
                                if modifiers.ctrl && modifiers.shift && key == Key::V {
                                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                                    continue;
                                }
                                if modifiers.shift && (key == Key::PageUp || key == Key::PageDown) {
                                    term.scroll_display(if key == Key::PageUp { Scroll::PageUp } else { Scroll::PageDown });
                                    continue;
                                }
                                if let Some(bytes) = key_bytes(key, modifiers, mode.contains(TermMode::APP_CURSOR)) {
                                    out.extend(bytes);
                                    term.selection = None;
                                    term.scroll_display(Scroll::Bottom);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            if let Some(text) = tab.listener.clipboard.lock().take() {
                ui.ctx().copy_text(text);
            }
            if !out.is_empty() {
                tab.send(out);
            }

            // Paint.
            let shared = tab.shared.lock();
            paint(ui, rect, &shared.term, cell_w, cell_h, &font, focused);
            drop(shared);
            if tab.input.is_none() {
                ui.painter().text(rect.center(), Align2::CENTER_CENTER, "Opening shell…", body(13.0), TEXT_3);
            }
        });
        let _ = RichText::new("");
    }
}

pub const TERM_BG: Color32 = Color32::from_rgb(0x0a, 0x0b, 0x0f);

fn key_bytes(key: Key, m: Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    let csi = |s: &str| format!("\x1b[{s}").into_bytes();
    let modcode = 1 + (m.shift as u8) + (m.alt as u8) * 2 + (m.ctrl as u8) * 4;
    let arrow = |c: char| {
        if modcode > 1 {
            format!("\x1b[1;{modcode}{c}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{c}").into_bytes()
        } else {
            format!("\x1b[{c}").into_bytes()
        }
    };
    let tilde = |n: u8| if modcode > 1 { format!("\x1b[{n};{modcode}~").into_bytes() } else { format!("\x1b[{n}~").into_bytes() };
    Some(match key {
        Key::Enter => {
            if m.alt {
                b"\x1b\r".to_vec()
            } else {
                b"\r".to_vec()
            }
        }
        Key::Backspace => {
            if m.ctrl {
                vec![0x08]
            } else if m.alt {
                b"\x1b\x7f".to_vec()
            } else {
                vec![0x7f]
            }
        }
        Key::Tab => {
            if m.shift {
                csi("Z")
            } else {
                b"\t".to_vec()
            }
        }
        Key::Escape => b"\x1b".to_vec(),
        Key::ArrowUp => arrow('A'),
        Key::ArrowDown => arrow('B'),
        Key::ArrowRight => arrow('C'),
        Key::ArrowLeft => arrow('D'),
        Key::Home => arrow('H'),
        Key::End => arrow('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F1 => b"\x1bOP".to_vec(),
        Key::F2 => b"\x1bOQ".to_vec(),
        Key::F3 => b"\x1bOR".to_vec(),
        Key::F4 => b"\x1bOS".to_vec(),
        Key::F5 => tilde(15),
        Key::F6 => tilde(17),
        Key::F7 => tilde(18),
        Key::F8 => tilde(19),
        Key::F9 => tilde(20),
        Key::F10 => tilde(21),
        Key::F11 => tilde(23),
        Key::F12 => tilde(24),
        _ => {
            // Ctrl or Alt with a letter, digit or symbol.
            let name = key.symbol_or_name();
            let mut chars = name.chars();
            let c = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            if m.ctrl && !m.alt {
                let lower = c.to_ascii_lowercase();
                return match lower {
                    'a'..='z' => Some(vec![lower as u8 - b'a' + 1]),
                    '[' | '3' => Some(vec![0x1b]),
                    '\\' | '4' => Some(vec![0x1c]),
                    ']' | '5' => Some(vec![0x1d]),
                    '6' => Some(vec![0x1e]),
                    '/' | '7' | '-' => Some(vec![0x1f]),
                    ' ' | '2' | '@' => Some(vec![0x00]),
                    _ => None,
                };
            }
            if m.alt && !m.ctrl {
                let ch = if m.shift { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() };
                return Some(format!("\x1b{ch}").into_bytes());
            }
            return None;
        }
    })
}

const ANSI: [Color32; 16] = [
    Color32::from_rgb(0x1c, 0x20, 0x29),
    Color32::from_rgb(0xf8, 0x71, 0x71),
    Color32::from_rgb(0x34, 0xd3, 0x99),
    Color32::from_rgb(0xfb, 0xbf, 0x24),
    Color32::from_rgb(0x60, 0xa5, 0xfa),
    Color32::from_rgb(0xa7, 0x8b, 0xfa),
    Color32::from_rgb(0x22, 0xd3, 0xee),
    Color32::from_rgb(0xd5, 0xd9, 0xe0),
    Color32::from_rgb(0x5a, 0x60, 0x70),
    Color32::from_rgb(0xfc, 0xa5, 0xa5),
    Color32::from_rgb(0x6e, 0xe7, 0xb7),
    Color32::from_rgb(0xfd, 0xe0, 0x47),
    Color32::from_rgb(0x93, 0xc5, 0xfd),
    Color32::from_rgb(0xc4, 0xb5, 0xfd),
    Color32::from_rgb(0x67, 0xe8, 0xf9),
    Color32::from_rgb(0xf5, 0xf7, 0xfa),
];
const FG: Color32 = Color32::from_rgb(0xe4, 0xe7, 0xec);

fn indexed(i: u8) -> Color32 {
    match i {
        0..=15 => ANSI[i as usize],
        16..=231 => {
            let i = i - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            Color32::from_rgb(level(i / 36), level((i / 6) % 6), level(i % 6))
        }
        _ => {
            let v = 8 + (i - 232) * 10;
            Color32::from_rgb(v, v, v)
        }
    }
}

fn resolve(color: AColor, term: &Term<Listener>, bold: bool) -> Color32 {
    let from_rgb = |c: Rgb| Color32::from_rgb(c.r, c.g, c.b);
    match color {
        AColor::Spec(c) => from_rgb(c),
        AColor::Indexed(i) => {
            let i = if bold && i < 8 { i + 8 } else { i };
            term.colors()[i as usize].map(from_rgb).unwrap_or_else(|| indexed(i))
        }
        AColor::Named(n) => {
            if let Some(c) = term.colors()[n] {
                return from_rgb(c);
            }
            match n {
                NamedColor::Foreground | NamedColor::BrightForeground => FG,
                NamedColor::Background => TERM_BG,
                NamedColor::Cursor => ACCENT_HOVER,
                NamedColor::DimForeground => TEXT_3,
                other => {
                    let idx = other as usize;
                    if idx < 16 {
                        let idx = if bold && idx < 8 { idx + 8 } else { idx };
                        ANSI[idx]
                    } else if (NamedColor::DimBlack as usize..=NamedColor::DimWhite as usize).contains(&idx) {
                        let base = ANSI[idx - NamedColor::DimBlack as usize];
                        Color32::from_rgb((base.r() as f32 * 0.66) as u8, (base.g() as f32 * 0.66) as u8, (base.b() as f32 * 0.66) as u8)
                    } else {
                        FG
                    }
                }
            }
        }
    }
}

fn paint(ui: &Ui, rect: Rect, term: &Term<Listener>, cell_w: f32, cell_h: f32, font: &egui::FontId, focused: bool) {
    let painter = ui.painter_at(rect);
    let grid = term.grid();
    let offset = grid.display_offset();
    let rows = grid.screen_lines();
    let cols = grid.columns();
    let selection = term.selection.as_ref().and_then(|s| s.to_range(term));
    let baseline = (cell_h - font.size * 1.18) / 2.0;

    for row in 0..rows {
        let line = Line(row as i32 - offset as i32);
        let y = rect.top() + row as f32 * cell_h;
        let grid_row = &grid[line];
        let mut run = String::new();
        let mut run_start = 0usize;
        let mut run_color = FG;
        let mut run_flags = Flags::empty();
        let flush = |run: &mut String, start: usize, color: Color32, flags: Flags| {
            if run.trim().is_empty() {
                run.clear();
                return;
            }
            let pos = Pos2::new(rect.left() + start as f32 * cell_w, y + baseline);
            let text = std::mem::take(run);
            let galley = painter.layout_no_wrap(text, font.clone(), color);
            let width = galley.size().x;
            painter.galley(pos, galley, color);
            if flags.intersects(Flags::UNDERLINE | Flags::DOUBLE_UNDERLINE | Flags::UNDERCURL | Flags::DOTTED_UNDERLINE | Flags::DASHED_UNDERLINE) {
                painter.hline(pos.x..=pos.x + width, y + cell_h - 2.0, Stroke::new(1.0, color));
            }
            if flags.contains(Flags::STRIKEOUT) {
                painter.hline(pos.x..=pos.x + width, y + cell_h / 2.0, Stroke::new(1.0, color));
            }
        };
        for col in 0..cols {
            let cell = &grid_row[Column(col)];
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let bold = cell.flags.contains(Flags::BOLD);
            let mut fg = resolve(cell.fg, term, bold);
            let mut bg = resolve(cell.bg, term, false);
            if cell.flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if cell.flags.contains(Flags::DIM) {
                fg = alpha(fg, 150);
            }
            let point = Point::new(line, Column(col));
            if selection.as_ref().map(|s| s.contains(point)).unwrap_or(false) {
                bg = alpha(ACCENT, 110);
            }
            if bg != TERM_BG {
                let w = if cell.flags.contains(Flags::WIDE_CHAR) { 2.0 } else { 1.0 };
                painter.rect_filled(Rect::from_min_size(Pos2::new(rect.left() + col as f32 * cell_w, y), vec2(cell_w * w + 0.5, cell_h)), 0.0, bg);
            }
            let hidden = cell.flags.contains(Flags::HIDDEN);
            let ch = if hidden { ' ' } else { cell.c };
            let style_flags = cell.flags & (Flags::UNDERLINE | Flags::STRIKEOUT);
            let wide = cell.flags.contains(Flags::WIDE_CHAR) || !ch.is_ascii();
            if fg != run_color || style_flags != run_flags || wide {
                flush(&mut run, run_start, run_color, run_flags);
                run_start = col;
                run_color = fg;
                run_flags = style_flags;
            }
            run.push(ch);
            if let Some(extra) = cell.zerowidth() {
                run.extend(extra.iter());
            }
            if wide {
                // Draw wide and non-ASCII glyphs on their own so the grid stays aligned.
                flush(&mut run, run_start, run_color, run_flags);
                run_start = col + 1;
            }
        }
        flush(&mut run, run_start, run_color, run_flags);
    }

    // Cursor
    if term.mode().contains(TermMode::SHOW_CURSOR) && offset == 0 {
        let c = term.grid().cursor.point;
        let x = rect.left() + c.column.0 as f32 * cell_w;
        let y = rect.top() + c.line.0 as f32 * cell_h;
        let cursor = Rect::from_min_size(Pos2::new(x, y), vec2(cell_w, cell_h));
        if focused {
            painter.rect_filled(cursor, 1.0, alpha(ACCENT_HOVER, 200));
            let cell = &term.grid()[c.line][c.column];
            if cell.c != ' ' {
                painter.text(Pos2::new(x, y + baseline), Align2::LEFT_TOP, cell.c, font.clone(), TERM_BG);
            }
        } else {
            painter.rect_stroke(cursor.shrink(0.5), 1.0, Stroke::new(1.0, ACCENT_HOVER), StrokeKind::Inside);
        }
    }
    if offset > 0 {
        let text = format!("↑ {offset} lines  ·  Shift+PgDn or type to return");
        let g = painter.layout_no_wrap(text, body(11.5), TEXT_2);
        let r = Rect::from_min_size(Pos2::new(rect.right() - g.size().x - 24.0, rect.top() + 6.0), g.size() + vec2(14.0, 8.0));
        painter.rect_filled(r, 6.0, SURFACE_3);
        painter.galley(r.min + vec2(7.0, 4.0), g, TEXT_2);
    }
}
