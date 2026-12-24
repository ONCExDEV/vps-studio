//! Shared controls: buttons, inputs, cards, tags, meters and charts.

use egui::{vec2, Align2, Color32, CornerRadius, Frame, Margin, Pos2, Rect, Response, RichText, Sense, Shape, Stroke, StrokeKind, Ui, Vec2, Widget};

use super::icons::{self, Icon};
use super::theme::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

/// A button with an optional leading icon.
pub fn button(ui: &mut Ui, kind: Kind, icon: Option<Icon>, label: &str) -> Response {
    button_enabled(ui, kind, icon, label, true)
}

pub fn button_enabled(ui: &mut Ui, kind: Kind, icon: Option<Icon>, label: &str, enabled: bool) -> Response {
    let font = if kind == Kind::Primary { strong(13.0) } else { body(13.0) };
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, TEXT);
    let icon_w = if icon.is_some() { if label.is_empty() { 16.0 } else { 22.0 } } else { 0.0 };
    let pad = if label.is_empty() { 6.0 } else { 12.0 };
    let width = (galley.size().x + icon_w + pad * 2.0).max(30.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 30.0), if enabled { Sense::click() } else { Sense::hover() });
    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let (fill, stroke, fg) = match kind {
        Kind::Primary => (if hovered { ACCENT_HOVER } else { ACCENT }, Stroke::NONE, ACCENT_INK),
        Kind::Secondary => (if hovered { SURFACE_3 } else { SURFACE_2 }, Stroke::new(1.0, if hovered { BORDER_STRONG } else { BORDER }), if hovered { TEXT } else { TEXT_2 }),
        Kind::Ghost => (if hovered { SURFACE_3 } else { Color32::TRANSPARENT }, Stroke::NONE, if hovered { TEXT } else { TEXT_2 }),
        Kind::Danger => (if hovered { soft(DANGER) } else { SURFACE_2 }, Stroke::new(1.0, if hovered { DANGER } else { BORDER }), if hovered { DANGER } else { TEXT_2 }),
    };
    let rect_draw = if pressed { rect.shrink(0.5) } else { rect };
    let painter = ui.painter();
    painter.rect(rect_draw, R_SM, fill, stroke, StrokeKind::Inside);
    let fg = if enabled { fg } else { alpha(fg, 110) };
    let mut x = rect.left() + pad;
    if let Some(icon) = icon {
        icons::paint(painter, Rect::from_min_size(Pos2::new(x, rect.center().y - 8.0), Vec2::splat(16.0)), icon, fg);
        x += icon_w;
    }
    if !label.is_empty() {
        painter.galley(Pos2::new(x, rect.center().y - galley.size().y / 2.0), galley, fg);
    }
    if enabled && hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// A square icon-only button with a tooltip.
pub fn icon_button(ui: &mut Ui, icon: Icon, tip: &str) -> Response {
    icon_button_sized(ui, icon, tip, 28.0, false)
}

pub fn icon_button_sized(ui: &mut Ui, icon: Icon, tip: &str, size: f32, active: bool) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = response.hovered();
    if hovered || active {
        ui.painter().rect_filled(rect, R_SM, if active { soft(ACCENT) } else { SURFACE_3 });
    }
    let color = if active { ACCENT_HOVER } else if hovered { TEXT } else { TEXT_3 };
    icons::paint(ui.painter(), rect.shrink(size * 0.22), icon, color);
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if tip.is_empty() {
        response
    } else {
        response.on_hover_text(tip)
    }
}

/// A single-line text field in the app's style.
pub fn input(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    egui::TextEdit::singleline(value)
        .hint_text(RichText::new(hint).color(TEXT_4))
        .desired_width(width)
        .margin(Margin::symmetric(9, 6))
        .background_color(BG)
        .ui(ui)
}

pub fn password(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    egui::TextEdit::singleline(value)
        .password(true)
        .hint_text(RichText::new(hint).color(TEXT_4))
        .desired_width(width)
        .margin(Margin::symmetric(9, 6))
        .background_color(BG)
        .ui(ui)
}

/// A search field with a magnifier icon.
pub fn search(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    let response = egui::TextEdit::singleline(value)
        .hint_text(RichText::new(hint).color(TEXT_4))
        .desired_width(width)
        .margin(Margin { left: 28, right: 8, top: 6, bottom: 6 })
        .background_color(BG)
        .ui(ui);
    let r = response.rect;
    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(r.left() + 15.0, r.center().y), Vec2::splat(14.0)), Icon::Search, TEXT_4);
    response
}

/// A labelled field above its control.
pub fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).size(12.0).color(TEXT_3));
        ui.add_space(2.0);
        add(ui);
    });
    ui.add_space(8.0);
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(SURFACE_2)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(R_LG)
        .inner_margin(Margin::same(16))
        .show(ui, |ui| ui.vertical(add).inner)
        .inner
}

/// A fixed-width, top-down column, for laying cards side by side in a row.
pub fn column<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(vec2(width, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.set_width(width);
        add(ui)
    })
    .inner
}

pub fn card_padded<R>(ui: &mut Ui, margin: i8, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new().fill(SURFACE_2).stroke(Stroke::new(1.0, BORDER)).corner_radius(R_LG).inner_margin(Margin::same(margin)).show(ui, |ui| ui.vertical(add).inner).inner
}

/// A small rounded label.
pub fn tag(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let galley = ui.painter().layout_no_wrap(text.to_owned(), body(11.5), color);
    let size = vec2(galley.size().x + 14.0, 20.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let fill = if color == TEXT_2 || color == TEXT_3 { SURFACE_3 } else { soft(color) };
    ui.painter().rect_filled(rect, 10.0, fill);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
    response
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 6.0, soft(color));
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

pub fn section(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title.to_uppercase()).size(11.0).color(TEXT_3).font(strong(11.0)));
    ui.add_space(4.0);
}

pub fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).font(strong(18.0)).color(TEXT));
}

pub fn muted(ui: &mut Ui, text: &str) -> Response {
    ui.label(RichText::new(text).color(TEXT_3))
}

/// A horizontal usage bar.
pub fn meter(ui: &mut Ui, fraction: f32, color: Color32, width: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(width, 6.0), Sense::hover());
    ui.painter().rect_filled(rect, 3.0, SURFACE_3);
    let mut fill = rect;
    fill.set_width(rect.width() * fraction.clamp(0.0, 1.0));
    if fill.width() > 0.5 {
        ui.painter().rect_filled(fill, 3.0, color);
    }
}

pub fn level_color(percent: f64, warn: f64, crit: f64) -> Color32 {
    if percent >= crit {
        DANGER
    } else if percent >= warn {
        WARN
    } else {
        ACCENT
    }
}

/// A centered message for empty or loading views.
pub fn empty(ui: &mut Ui, icon: Icon, heading: &str, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.3).max(24.0));
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
        ui.painter().rect_filled(rect, R_LG, SURFACE_2);
        icons::paint(ui.painter(), rect.shrink(12.0), icon, TEXT_3);
        ui.add_space(10.0);
        ui.label(RichText::new(heading).font(strong(15.0)).color(TEXT));
        if !text.is_empty() {
            ui.add_space(2.0);
            ui.label(RichText::new(text).color(TEXT_3));
        }
    });
}

pub fn loading(ui: &mut Ui, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.35).max(24.0));
        ui.add(egui::Spinner::new().size(20.0).color(ACCENT_HOVER));
        ui.add_space(8.0);
        ui.label(RichText::new(text).color(TEXT_3));
    });
}

pub fn error_box(ui: &mut Ui, text: &str) {
    Frame::new().fill(soft(DANGER)).corner_radius(R).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.horizontal(|ui| {
            icons::show(ui, Icon::Alert, 16.0, DANGER);
            ui.add(egui::Label::new(RichText::new(text).color(TEXT)).wrap());
        });
    });
}

pub fn note_box(ui: &mut Ui, color: Color32, icon: Icon, text: &str) {
    Frame::new().fill(soft(color)).corner_radius(R).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.horizontal(|ui| {
            icons::show(ui, icon, 16.0, color);
            ui.add(egui::Label::new(RichText::new(text).color(TEXT_2)).wrap());
        });
    });
}

/// An on/off switch. Returns true when it changed.
pub fn switch(ui: &mut Ui, on: &mut bool) -> Response {
    let (rect, mut response) = ui.allocate_exact_size(vec2(34.0, 20.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let t = ui.ctx().animate_bool_with_time(response.id, *on, 0.12);
    let fill = Color32::from_rgb(
        (SURFACE_3.r() as f32 + (ACCENT.r() as f32 - SURFACE_3.r() as f32) * t) as u8,
        (SURFACE_3.g() as f32 + (ACCENT.g() as f32 - SURFACE_3.g() as f32) * t) as u8,
        (SURFACE_3.b() as f32 + (ACCENT.b() as f32 - SURFACE_3.b() as f32) * t) as u8,
    );
    ui.painter().rect(rect, 10.0, fill, Stroke::new(1.0, if *on { ACCENT } else { BORDER_STRONG }), StrokeKind::Inside);
    let x = egui::lerp(rect.left() + 10.0..=rect.right() - 10.0, t);
    ui.painter().circle_filled(Pos2::new(x, rect.center().y), 7.0, if *on { TEXT } else { TEXT_2 });
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// A tick box with a label. The empty box has a clear outline and a ticked one
/// is filled, so the state is visible at a glance on every background.
pub fn checkbox(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    const BOX: f32 = 18.0;
    let galley = ui.painter().layout_no_wrap(label.to_owned(), body(13.0), TEXT);
    let width = if label.is_empty() { BOX } else { BOX + 9.0 + galley.size().x };
    let (rect, mut response) = ui.allocate_exact_size(vec2(width, 26.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let ticked = *on;
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, ticked, label));
    let hovered = response.hovered();
    let square = Rect::from_min_size(Pos2::new(rect.left(), rect.center().y - BOX / 2.0), Vec2::splat(BOX));
    let (fill, line) = match (ticked, hovered) {
        (true, false) => (ACCENT, ACCENT),
        (true, true) => (ACCENT_HOVER, ACCENT_HOVER),
        (false, false) => (BG, TEXT_3),
        (false, true) => (BG, TEXT),
    };
    ui.painter().rect(square, 5.0, fill, Stroke::new(1.5, line), StrokeKind::Inside);
    if ticked {
        let at = |x: f32, y: f32| square.min + vec2(x, y) * BOX;
        ui.painter().add(Shape::line(vec![at(0.25, 0.53), at(0.43, 0.70), at(0.75, 0.33)], Stroke::new(2.2, ACCENT_INK)));
    }
    if response.has_focus() {
        ui.painter().rect_stroke(square.expand(2.0), 7.0, Stroke::new(1.0, ACCENT_HOVER), StrokeKind::Outside);
    }
    if !label.is_empty() {
        ui.painter().galley_with_override_text_color(Pos2::new(square.right() + 9.0, rect.center().y - galley.size().y / 2.0), galley, if ticked || hovered { TEXT } else { TEXT_2 });
    }
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// A row with a label and description on the left and a control on the right.
pub fn setting_row(ui: &mut Ui, label: &str, help: &str, control: impl FnOnce(&mut Ui)) {
    let width = ui.available_width();
    let label_w = (width - 230.0).max(160.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(vec2(label_w, 20.0), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(label_w);
            ui.label(RichText::new(label).color(TEXT));
            if !help.is_empty() {
                ui.add(egui::Label::new(RichText::new(help).size(12.0).color(TEXT_3)).wrap());
            }
        });
        let rest = ui.available_width();
        ui.allocate_ui_with_layout(vec2(rest, 28.0), egui::Layout::right_to_left(egui::Align::Center), control);
    });
    ui.add_space(12.0);
}

/// Segmented control. Returns true when the value changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let mut changed = false;
    Frame::new().fill(BG).stroke(Stroke::new(1.0, BORDER)).corner_radius(R_SM).inner_margin(Margin::same(2)).show(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.horizontal(|ui| {
            for (option, label) in options {
                let selected = *value == *option;
                let galley = ui.painter().layout_no_wrap((*label).to_owned(), body(12.5), TEXT);
                let (rect, response) = ui.allocate_exact_size(vec2(galley.size().x + 16.0, 24.0), Sense::click());
                if selected {
                    ui.painter().rect_filled(rect, R_SM - 2, SURFACE_3);
                } else if response.hovered() {
                    ui.painter().rect_filled(rect, R_SM - 2, SURFACE_2);
                }
                let color = if selected { TEXT } else { TEXT_3 };
                ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
                if response.clicked() && !selected {
                    *value = *option;
                    changed = true;
                }
            }
        });
    });
    changed
}

/// A filled area chart over the last `values`, scaled to `max` (or the data's own peak).
pub struct Chart<'a> {
    pub values: &'a [f32],
    pub second: Option<&'a [f32]>,
    pub max: Option<f32>,
    pub color: Color32,
    pub second_color: Color32,
    pub height: f32,
    pub format: &'a dyn Fn(f32) -> String,
    pub times: Option<&'a [u64]>,
    pub grid: bool,
    /// Number of points the full width stands for; fewer values fill from the right.
    pub span: usize,
}

impl Chart<'_> {
    pub fn show(self, ui: &mut Ui) -> Response {
        let width = ui.available_width();
        let (rect, response) = ui.allocate_exact_size(vec2(width, self.height), Sense::hover());
        let painter = ui.painter_at(rect.expand(2.0));
        let peak = self.values.iter().chain(self.second.unwrap_or(&[]).iter()).copied().fold(0.0f32, f32::max);
        let max = self.max.unwrap_or_else(|| nice_ceiling(peak.max(1.0)));
        if self.grid {
            for i in 0..=3 {
                let y = rect.bottom() - rect.height() * i as f32 / 3.0;
                painter.hline(rect.x_range(), y, Stroke::new(1.0, alpha(BORDER, 160)));
            }
        }
        let n = self.values.len().max(self.second.map(|s| s.len()).unwrap_or(0)).max(self.span);
        let draw = |values: &[f32], color: Color32| {
            if values.len() < 2 {
                return;
            }
            let count = n.max(2);
            let offset = count - values.len();
            let step = rect.width() / (count - 1) as f32;
            let pts: Vec<Pos2> = values
                .iter()
                .enumerate()
                .map(|(i, v)| Pos2::new(rect.left() + (i + offset) as f32 * step, rect.bottom() - (v / max).clamp(0.0, 1.0) * (rect.height() - 2.0)))
                .collect();
            // Area as vertical strips, which stays correct for any shape.
            let mut mesh = egui::Mesh::default();
            let top = alpha(color, 60);
            let bottom = alpha(color, 4);
            for w in pts.windows(2) {
                let base = mesh.vertices.len() as u32;
                mesh.colored_vertex(w[0], top);
                mesh.colored_vertex(w[1], top);
                mesh.colored_vertex(Pos2::new(w[1].x, rect.bottom()), bottom);
                mesh.colored_vertex(Pos2::new(w[0].x, rect.bottom()), bottom);
                mesh.add_triangle(base, base + 1, base + 2);
                mesh.add_triangle(base, base + 2, base + 3);
            }
            painter.add(Shape::mesh(mesh));
            painter.add(Shape::line(pts, Stroke::new(1.5, color)));
        };
        if let Some(second) = self.second {
            draw(second, self.second_color);
        }
        draw(self.values, self.color);
        // Scale labels on top of the lines, on a backing so they stay readable.
        if self.grid {
            for i in 1..=3 {
                let y = rect.bottom() - rect.height() * i as f32 / 3.0;
                let galley = painter.layout_no_wrap((self.format)(max * i as f32 / 3.0), body(10.5), TEXT_4);
                let at = Pos2::new(rect.left() + 2.0, y + 2.0);
                painter.rect_filled(Rect::from_min_size(at, galley.size()).expand2(vec2(3.0, 1.0)), 3.0, alpha(SURFACE_1, 220));
                painter.galley(at, galley, TEXT_4);
            }
        }

        if let Some(pos) = response.hover_pos() {
            if n >= 2 {
                let step = rect.width() / (n - 1) as f32;
                let index = (((pos.x - rect.left()) / step).round() as usize).min(n - 1);
                let x = rect.left() + index as f32 * step;
                painter.vline(x, rect.y_range(), Stroke::new(1.0, BORDER_STRONG));
                let value_at = |values: &[f32]| {
                    let offset = n - values.len();
                    index.checked_sub(offset).and_then(|i| values.get(i)).copied()
                };
                let mut text = String::new();
                if let Some(times) = self.times {
                    let offset = n - times.len().min(n);
                    if let Some(t) = index.checked_sub(offset).and_then(|i| times.get(i)) {
                        text.push_str(&super::fmt::clock(*t));
                        text.push('\n');
                    }
                }
                if let Some(v) = value_at(self.values) {
                    text.push_str(&(self.format)(v));
                }
                if let Some(second) = self.second {
                    if let Some(v) = value_at(second) {
                        text.push_str(&format!("  ·  {}", (self.format)(v)));
                    }
                }
                let galley = painter.layout_no_wrap(text, body(11.5), TEXT);
                let mut bx = Rect::from_min_size(Pos2::new(x + 8.0, rect.top() + 4.0), galley.size() + vec2(12.0, 8.0));
                if bx.right() > rect.right() {
                    bx = bx.translate(vec2(-bx.width() - 16.0, 0.0));
                }
                painter.rect(bx, R_SM, SURFACE_3, Stroke::new(1.0, BORDER_STRONG), StrokeKind::Inside);
                painter.galley(bx.min + vec2(6.0, 4.0), galley, TEXT);
            }
        }
        response
    }
}

pub fn nice_ceiling(v: f32) -> f32 {
    if v <= 0.0 {
        return 1.0;
    }
    let exp = 10f32.powf(v.log10().floor());
    for m in [1.0, 2.0, 2.5, 5.0, 10.0] {
        if v <= m * exp {
            return m * exp;
        }
    }
    10.0 * exp
}

/// A tiny line chart without axes.
pub fn sparkline(ui: &mut Ui, values: &[f32], max: Option<f32>, color: Color32, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    if values.len() < 2 {
        return;
    }
    let peak = values.iter().copied().fold(0.0f32, f32::max);
    let max = max.unwrap_or(peak.max(1.0) * 1.15);
    let step = rect.width() / (values.len() - 1) as f32;
    let pts: Vec<Pos2> = values.iter().enumerate().map(|(i, v)| Pos2::new(rect.left() + i as f32 * step, rect.bottom() - (v / max).clamp(0.0, 1.0) * rect.height())).collect();
    let mut mesh = egui::Mesh::default();
    for w in pts.windows(2) {
        let base = mesh.vertices.len() as u32;
        mesh.colored_vertex(w[0], alpha(color, 50));
        mesh.colored_vertex(w[1], alpha(color, 50));
        mesh.colored_vertex(Pos2::new(w[1].x, rect.bottom()), alpha(color, 0));
        mesh.colored_vertex(Pos2::new(w[0].x, rect.bottom()), alpha(color, 0));
        mesh.add_triangle(base, base + 1, base + 2);
        mesh.add_triangle(base, base + 2, base + 3);
    }
    ui.painter().add(Shape::mesh(mesh));
    ui.painter().add(Shape::line(pts, Stroke::new(1.5, color)));
}

/// Paints a selectable list row's background. Returns the response.
pub fn row_bg(ui: &Ui, rect: Rect, response: &Response, selected: bool) {
    let fill = if selected {
        soft(ACCENT)
    } else if response.hovered() {
        SURFACE_2
    } else {
        Color32::TRANSPARENT
    };
    if fill != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, CornerRadius::same(R_SM), fill);
    }
}

/// A key-value line used in info cards.
pub fn kv(ui: &mut Ui, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).color(TEXT_3));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(egui::Label::new(RichText::new(value).color(TEXT)).truncate());
        });
    });
}

/// Table header cell that toggles sorting; returns true when clicked.
pub fn sort_header(ui: &mut Ui, label: &str, width: f32, active: bool, descending: bool, right: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(vec2(width, 24.0), Sense::click());
    let color = if active { TEXT } else if response.hovered() { TEXT_2 } else { TEXT_3 };
    let text = if active { format!("{label} {}", if descending { "↓" } else { "↑" }) } else { label.to_owned() };
    let (pos, align) = if right { (Pos2::new(rect.right() - 6.0, rect.center().y), Align2::RIGHT_CENTER) } else { (Pos2::new(rect.left() + 6.0, rect.center().y), Align2::LEFT_CENTER) };
    ui.painter().text(pos, align, text, strong(11.5), color);
    response.clicked()
}

/// Text clipped to a width with an ellipsis, painted at a position.
pub fn clipped_text(ui: &Ui, rect: Rect, text: &str, font: egui::FontId, color: Color32, right: bool) {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width().max(1.0));
    let galley = ui.painter().layout_job(job);
    let x = if right { rect.right() - galley.size().x } else { rect.left() };
    ui.painter().galley(Pos2::new(x, rect.center().y - galley.size().y / 2.0), galley, color);
}

/// True when Enter was pressed in this text box. Works whether or not the box
/// keeps (or re-requests) keyboard focus after Enter.
pub fn submitted(ui: &Ui, r: &egui::Response) -> bool {
    (r.has_focus() || r.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter))
}
