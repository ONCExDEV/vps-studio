//! Colours, fonts and the egui style. All colours come from here; panels never
//! use a raw colour value of their own.

use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke, Visuals};

pub const BG: Color32 = Color32::from_rgb(0x08, 0x09, 0x0c);
pub const SURFACE_1: Color32 = Color32::from_rgb(0x0d, 0x0f, 0x14);
pub const SURFACE_2: Color32 = Color32::from_rgb(0x12, 0x15, 0x1c);
pub const SURFACE_3: Color32 = Color32::from_rgb(0x17, 0x1b, 0x23);
pub const HOVER: Color32 = Color32::from_rgb(0x1b, 0x20, 0x2a);
pub const BORDER: Color32 = Color32::from_rgb(0x1c, 0x20, 0x29);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x2a, 0x30, 0x3c);

pub const TEXT: Color32 = Color32::from_rgb(0xf5, 0xf7, 0xfa);
pub const TEXT_2: Color32 = Color32::from_rgb(0xa1, 0xa7, 0xb3);
pub const TEXT_3: Color32 = Color32::from_rgb(0x7a, 0x82, 0x90);
pub const TEXT_4: Color32 = Color32::from_rgb(0x5a, 0x60, 0x70);

pub const ACCENT: Color32 = Color32::from_rgb(0x8b, 0x5c, 0xf6);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0xa7, 0x8b, 0xfa);
pub const ACCENT_INK: Color32 = Color32::from_rgb(0x0b, 0x06, 0x16);

pub const OK: Color32 = Color32::from_rgb(0x34, 0xd3, 0x99);
pub const WARN: Color32 = Color32::from_rgb(0xfb, 0xbf, 0x24);
pub const DANGER: Color32 = Color32::from_rgb(0xf8, 0x71, 0x71);
pub const INFO: Color32 = Color32::from_rgb(0x60, 0xa5, 0xfa);

pub const R_SM: u8 = 6;
pub const R: u8 = 8;
pub const R_LG: u8 = 12;

pub fn soft(color: Color32) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 30)
}

pub fn alpha(color: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
}

pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn body(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, semibold())
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Folders that hold the system's fonts, most specific first.
fn font_dirs() -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        dirs.push(std::env::var_os("WINDIR").map(PathBuf::from).unwrap_or_else(|| "C:\\Windows".into()).join("Fonts"));
        dirs.extend(dirs::data_local_dir().map(|d| d.join("Microsoft\\Windows\\Fonts")));
    }
    #[cfg(target_os = "macos")]
    {
        dirs.extend(["/System/Library/Fonts", "/System/Library/Fonts/Supplemental", "/Library/Fonts"].map(PathBuf::from));
        dirs.extend(dirs::home_dir().map(|h| h.join("Library/Fonts")));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        dirs.extend(dirs::data_dir().map(|d| d.join("fonts")));
        dirs.extend(dirs::home_dir().map(|h| h.join(".fonts")));
        dirs.extend(["/usr/local/share/fonts", "/usr/share/fonts"].map(PathBuf::from));
    }
    dirs
}

/// Finds a font file by name in `dir` or a few folders below it (Linux keeps
/// fonts in per-family subfolders such as truetype/dejavu).
fn find_font(dir: &std::path::Path, name: &str, depth: u32) -> Option<Vec<u8>> {
    if let Ok(bytes) = std::fs::read(dir.join(name)) {
        return Some(bytes);
    }
    if depth == 0 {
        return None;
    }
    let mut subdirs: Vec<_> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    subdirs.sort();
    subdirs.iter().find_map(|d| find_font(d, name, depth - 1))
}

fn load_system_font(names: &[&str]) -> Option<Vec<u8>> {
    let dirs = font_dirs();
    names.iter().find_map(|name| dirs.iter().find_map(|dir| find_font(dir, name, if cfg!(windows) { 0 } else { 3 })))
}

/// Font files to try, per role, on this system.
#[cfg(windows)]
mod faces {
    pub const UI: &[&str] = &["segoeui.ttf"];
    pub const SEMIBOLD: &[&str] = &["seguisb.ttf"];
    pub const MONO: &[&str] = &["CascadiaMono.ttf", "CascadiaCode.ttf", "consola.ttf"];
    pub const SYMBOLS: &[&str] = &["seguisym.ttf"];
}
#[cfg(target_os = "macos")]
mod faces {
    pub const UI: &[&str] = &["Arial.ttf"];
    pub const SEMIBOLD: &[&str] = &["Arial Bold.ttf"];
    pub const MONO: &[&str] = &["Menlo.ttc", "Courier New.ttf"];
    pub const SYMBOLS: &[&str] = &["Apple Symbols.ttf"];
}
#[cfg(all(unix, not(target_os = "macos")))]
mod faces {
    pub const UI: &[&str] = &["Inter-Regular.ttf", "NotoSans-Regular.ttf", "Ubuntu-R.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf"];
    pub const SEMIBOLD: &[&str] = &["Inter-SemiBold.ttf", "NotoSans-SemiBold.ttf", "Ubuntu-M.ttf", "DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf"];
    pub const MONO: &[&str] = &["JetBrainsMono-Regular.ttf", "UbuntuMono-R.ttf", "DejaVuSansMono.ttf", "LiberationMono-Regular.ttf", "NotoSansMono-Regular.ttf"];
    pub const SYMBOLS: &[&str] = &["DejaVuSans.ttf", "NotoSansSymbols2-Regular.ttf"];
}

/// Uses the system's own UI and code fonts (Segoe UI and Cascadia Mono on
/// Windows, their nearest match elsewhere), with egui's bundled fonts as
/// fallback for anything they lack.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut add = |key: &str, files: &[&str], family: FontFamily, front: bool| {
        if let Some(bytes) = load_system_font(files) {
            fonts.font_data.insert(key.into(), std::sync::Arc::new(FontData::from_owned(bytes)));
            let list = fonts.families.entry(family).or_default();
            if front {
                list.insert(0, key.into());
            } else {
                list.push(key.into());
            }
            true
        } else {
            false
        }
    };
    add("ui", faces::UI, FontFamily::Proportional, true);
    add("mono", faces::MONO, FontFamily::Monospace, true);
    add("symbols", faces::SYMBOLS, FontFamily::Proportional, false);
    add("symbols-mono", faces::SYMBOLS, FontFamily::Monospace, false);
    // Semibold for headings and emphasis; falls back to the regular face.
    let semibold_loaded = load_system_font(faces::SEMIBOLD);
    let mut semibold_list = Vec::new();
    if let Some(bytes) = semibold_loaded {
        fonts.font_data.insert("semibold".into(), std::sync::Arc::new(FontData::from_owned(bytes)));
        semibold_list.push("semibold".to_owned());
    }
    semibold_list.extend(fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default());
    fonts.families.insert(semibold(), semibold_list);
    ctx.set_fonts(fonts);
}

pub fn apply(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        use egui::TextStyle;
        style.text_styles = [
            (TextStyle::Small, body(11.5)),
            (TextStyle::Body, body(13.5)),
            (TextStyle::Button, body(13.0)),
            (TextStyle::Heading, strong(19.0)),
            (TextStyle::Monospace, mono(13.0)),
        ]
        .into();
        let s = &mut style.spacing;
        s.item_spacing = egui::vec2(8.0, 6.0);
        s.button_padding = egui::vec2(10.0, 5.0);
        s.interact_size = egui::vec2(28.0, 28.0);
        s.window_margin = Margin::same(16);
        s.menu_margin = Margin::same(6);
        s.scroll.bar_width = 8.0;
        s.scroll.floating = true;
        s.scroll.bar_inner_margin = 2.0;
        s.text_edit_width = 240.0;
        style.interaction.selectable_labels = false;
        style.animation_time = 0.12;

        let mut v = Visuals::dark();
        v.dark_mode = true;
        v.override_text_color = None;
        v.panel_fill = SURFACE_1;
        v.window_fill = SURFACE_2;
        v.extreme_bg_color = BG;
        v.faint_bg_color = SURFACE_2;
        v.window_stroke = Stroke::new(1.0, BORDER_STRONG);
        v.window_corner_radius = CornerRadius::same(R_LG);
        v.menu_corner_radius = CornerRadius::same(R);
        v.window_shadow = egui::Shadow { offset: [0, 12], blur: 40, spread: 0, color: Color32::from_black_alpha(150) };
        v.popup_shadow = egui::Shadow { offset: [0, 6], blur: 20, spread: 0, color: Color32::from_black_alpha(120) };
        v.selection.bg_fill = alpha(ACCENT, 70);
        v.selection.stroke = Stroke::new(1.0, ACCENT_HOVER);
        v.hyperlink_color = ACCENT_HOVER;
        v.warn_fg_color = WARN;
        v.error_fg_color = DANGER;
        v.text_cursor.stroke = Stroke::new(1.5, ACCENT_HOVER);
        v.indent_has_left_vline = false;

        let w = &mut v.widgets;
        let r = CornerRadius::same(R_SM);
        w.noninteractive.bg_fill = SURFACE_2;
        w.noninteractive.weak_bg_fill = SURFACE_2;
        w.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        w.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_2);
        w.noninteractive.corner_radius = r;

        w.inactive.bg_fill = SURFACE_2;
        w.inactive.weak_bg_fill = SURFACE_2;
        w.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        w.inactive.fg_stroke = Stroke::new(1.0, TEXT_2);
        w.inactive.corner_radius = r;
        w.inactive.expansion = 0.0;

        w.hovered.bg_fill = SURFACE_3;
        w.hovered.weak_bg_fill = SURFACE_3;
        w.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
        w.hovered.fg_stroke = Stroke::new(1.0, TEXT);
        w.hovered.corner_radius = r;
        w.hovered.expansion = 0.0;

        w.active.bg_fill = HOVER;
        w.active.weak_bg_fill = HOVER;
        w.active.bg_stroke = Stroke::new(1.0, ACCENT);
        w.active.fg_stroke = Stroke::new(1.0, TEXT);
        w.active.corner_radius = r;
        w.active.expansion = 0.0;

        w.open.bg_fill = SURFACE_3;
        w.open.weak_bg_fill = SURFACE_3;
        w.open.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
        w.open.fg_stroke = Stroke::new(1.0, TEXT);
        w.open.corner_radius = r;
        style.visuals = v;
    });
}
