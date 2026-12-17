//! A small, consistent line-icon set drawn as vectors on a 24×24 grid with
//! round joins, so every icon is crisp at any size and shares one stroke
//! weight. The logo is drawn the same way.

use egui::epaint::PathShape;
use egui::{vec2, Color32, Painter, Pos2, Rect, Response, Sense, Shape, Stroke, Ui, Vec2};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icon {
    Terminal,
    Activity,
    Folder,
    File,
    FileText,
    Code,
    Cpu,
    Layers,
    Logs,
    Shield,
    Settings,
    Search,
    Plus,
    X,
    Check,
    ChevronRight,
    ChevronDown,
    ChevronLeft,
    ArrowUp,
    Refresh,
    Upload,
    Download,
    Trash,
    Pencil,
    Save,
    Power,
    Server,
    Lock,
    Unlock,
    Eye,
    Play,
    Stop,
    Sparkles,
    Link,
    Home,
    More,
    Alert,
    Bell,
    Copy,
    Key,
    Star,
    Filter,
    FolderPlus,
    FilePlus,
    Plug,
    Disk,
    Network,
    Thermometer,
    Gauge,
    Info,
    Split,
}

struct Pen<'a> {
    painter: &'a Painter,
    origin: Pos2,
    scale: f32,
    stroke: Stroke,
    fill: Color32,
}

impl Pen<'_> {
    fn p(&self, x: f32, y: f32) -> Pos2 {
        self.origin + vec2(x, y) * self.scale
    }

    fn line(&self, pts: &[(f32, f32)]) {
        let points: Vec<Pos2> = pts.iter().map(|&(x, y)| self.p(x, y)).collect();
        self.painter.add(Shape::Path(PathShape::line(points, self.stroke)));
    }

    fn closed(&self, pts: &[(f32, f32)]) {
        let points: Vec<Pos2> = pts.iter().map(|&(x, y)| self.p(x, y)).collect();
        self.painter.add(Shape::Path(PathShape::closed_line(points, self.stroke)));
    }

    fn filled(&self, pts: &[(f32, f32)]) {
        let points: Vec<Pos2> = pts.iter().map(|&(x, y)| self.p(x, y)).collect();
        self.painter.add(Shape::convex_polygon(points, self.fill, Stroke::NONE));
    }

    /// A polygon with rounded corners (radius in grid units).
    fn round(&self, pts: &[(f32, f32)], r: f32, closed: bool) {
        let points = rounded(pts, r, closed);
        let points: Vec<Pos2> = points.iter().map(|&(x, y)| self.p(x, y)).collect();
        let shape = if closed { PathShape::closed_line(points, self.stroke) } else { PathShape::line(points, self.stroke) };
        self.painter.add(Shape::Path(shape));
    }

    fn rrect(&self, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) {
        self.round(&[(x0, y0), (x1, y0), (x1, y1), (x0, y1)], r, true);
    }

    fn circle(&self, cx: f32, cy: f32, r: f32) {
        self.painter.circle_stroke(self.p(cx, cy), r * self.scale, self.stroke);
    }

    fn dot(&self, cx: f32, cy: f32, r: f32) {
        self.painter.circle_filled(self.p(cx, cy), r * self.scale, self.stroke.color);
    }

    fn arc(&self, cx: f32, cy: f32, r: f32, from_deg: f32, to_deg: f32) {
        let steps = (((to_deg - from_deg).abs() / 10.0).ceil() as usize).max(4);
        let pts: Vec<(f32, f32)> = (0..=steps)
            .map(|i| {
                let a = (from_deg + (to_deg - from_deg) * i as f32 / steps as f32).to_radians();
                (cx + r * a.cos(), cy + r * a.sin())
            })
            .collect();
        self.line(&pts);
    }
}

fn rounded(pts: &[(f32, f32)], r: f32, closed: bool) -> Vec<(f32, f32)> {
    let n = pts.len();
    if n < 3 || r <= 0.0 {
        return pts.to_vec();
    }
    let mut out = Vec::with_capacity(n * 6);
    for i in 0..n {
        let cur = pts[i];
        if !closed && (i == 0 || i == n - 1) {
            out.push(cur);
            continue;
        }
        let prev = pts[(i + n - 1) % n];
        let next = pts[(i + 1) % n];
        let d1 = ((prev.0 - cur.0).hypot(prev.1 - cur.1)).max(0.001);
        let d2 = ((next.0 - cur.0).hypot(next.1 - cur.1)).max(0.001);
        let rr = r.min(d1 / 2.0).min(d2 / 2.0);
        let a = (cur.0 + (prev.0 - cur.0) / d1 * rr, cur.1 + (prev.1 - cur.1) / d1 * rr);
        let b = (cur.0 + (next.0 - cur.0) / d2 * rr, cur.1 + (next.1 - cur.1) / d2 * rr);
        for s in 0..=5 {
            let t = s as f32 / 5.0;
            let u = 1.0 - t;
            out.push((u * u * a.0 + 2.0 * u * t * cur.0 + t * t * b.0, u * u * a.1 + 2.0 * u * t * cur.1 + t * t * b.1));
        }
    }
    out
}

/// Paints `icon` centred in `rect`.
pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let size = rect.width().min(rect.height());
    let scale = size / 24.0;
    let origin = rect.center() - Vec2::splat(size / 2.0);
    let width = (2.0 * scale).clamp(1.25, 2.4);
    let pen = Pen { painter, origin, scale, stroke: Stroke::new(width, color), fill: color };
    draw(&pen, icon);
}

fn draw(g: &Pen, icon: Icon) {
    match icon {
        Icon::Terminal => {
            g.line(&[(4.5, 7.0), (9.5, 12.0), (4.5, 17.0)]);
            g.line(&[(12.5, 17.0), (19.5, 17.0)]);
        }
        Icon::Activity => g.line(&[(2.5, 12.0), (6.5, 12.0), (9.5, 4.5), (14.5, 19.5), (17.5, 12.0), (21.5, 12.0)]),
        Icon::Folder => g.round(&[(2.5, 5.0), (9.0, 5.0), (11.0, 7.5), (21.5, 7.5), (21.5, 19.5), (2.5, 19.5)], 2.0, true),
        Icon::FolderPlus => {
            g.round(&[(2.5, 5.0), (9.0, 5.0), (11.0, 7.5), (21.5, 7.5), (21.5, 19.5), (2.5, 19.5)], 2.0, true);
            g.line(&[(12.0, 10.5), (12.0, 16.5)]);
            g.line(&[(9.0, 13.5), (15.0, 13.5)]);
        }
        Icon::File => {
            g.round(&[(5.0, 2.5), (14.0, 2.5), (19.5, 8.0), (19.5, 21.5), (5.0, 21.5)], 2.0, true);
            g.line(&[(14.0, 2.5), (14.0, 8.0), (19.5, 8.0)]);
        }
        Icon::FilePlus => {
            g.round(&[(5.0, 2.5), (14.0, 2.5), (19.5, 8.0), (19.5, 21.5), (5.0, 21.5)], 2.0, true);
            g.line(&[(12.0, 11.5), (12.0, 17.5)]);
            g.line(&[(9.0, 14.5), (15.0, 14.5)]);
        }
        Icon::FileText => {
            g.round(&[(5.0, 2.5), (14.0, 2.5), (19.5, 8.0), (19.5, 21.5), (5.0, 21.5)], 2.0, true);
            g.line(&[(14.0, 2.5), (14.0, 8.0), (19.5, 8.0)]);
            g.line(&[(8.5, 13.0), (15.5, 13.0)]);
            g.line(&[(8.5, 17.0), (13.5, 17.0)]);
        }
        Icon::Code => {
            g.line(&[(8.0, 6.5), (2.5, 12.0), (8.0, 17.5)]);
            g.line(&[(16.0, 6.5), (21.5, 12.0), (16.0, 17.5)]);
        }
        Icon::Cpu => {
            g.rrect(5.0, 5.0, 19.0, 19.0, 2.5);
            g.rrect(9.0, 9.0, 15.0, 15.0, 1.0);
            for v in [9.5, 14.5] {
                g.line(&[(v, 2.0), (v, 5.0)]);
                g.line(&[(v, 19.0), (v, 22.0)]);
                g.line(&[(2.0, v), (5.0, v)]);
                g.line(&[(19.0, v), (22.0, v)]);
            }
        }
        Icon::Layers => {
            g.round(&[(12.0, 2.5), (21.5, 7.5), (12.0, 12.5), (2.5, 7.5)], 1.0, true);
            g.line(&[(2.5, 12.0), (12.0, 17.0), (21.5, 12.0)]);
            g.line(&[(2.5, 16.5), (12.0, 21.5), (21.5, 16.5)]);
        }
        Icon::Logs => {
            for y in [6.0, 12.0, 18.0] {
                g.dot(4.0, y, 1.2);
            }
            g.line(&[(8.5, 6.0), (21.0, 6.0)]);
            g.line(&[(8.5, 12.0), (21.0, 12.0)]);
            g.line(&[(8.5, 18.0), (16.0, 18.0)]);
        }
        Icon::Shield => g.round(&[(12.0, 2.5), (20.0, 5.5), (20.0, 12.0), (12.0, 21.5), (4.0, 12.0), (4.0, 5.5)], 2.0, true),
        Icon::Settings => {
            // A gear: eight rounded teeth around a hub.
            let mut pts = Vec::new();
            for i in 0..8 {
                let base = i as f32 * 45.0;
                for (da, r) in [(-9.0, 9.8), (9.0, 9.8), (13.5, 7.4), (31.5, 7.4)] {
                    let a = (base + da as f32).to_radians();
                    pts.push((12.0 + r * a.cos(), 12.0 + r * a.sin()));
                }
            }
            g.round(&pts, 0.9, true);
            g.circle(12.0, 12.0, 3.0);
        }
        Icon::Search => {
            g.circle(10.5, 10.5, 6.5);
            g.line(&[(15.5, 15.5), (21.0, 21.0)]);
        }
        Icon::Plus => {
            g.line(&[(12.0, 5.0), (12.0, 19.0)]);
            g.line(&[(5.0, 12.0), (19.0, 12.0)]);
        }
        Icon::X => {
            g.line(&[(6.0, 6.0), (18.0, 18.0)]);
            g.line(&[(18.0, 6.0), (6.0, 18.0)]);
        }
        Icon::Check => g.line(&[(4.5, 12.5), (9.5, 17.5), (19.5, 6.5)]),
        Icon::ChevronRight => g.line(&[(9.5, 6.0), (15.5, 12.0), (9.5, 18.0)]),
        Icon::ChevronLeft => g.line(&[(14.5, 6.0), (8.5, 12.0), (14.5, 18.0)]),
        Icon::ChevronDown => g.line(&[(6.0, 9.5), (12.0, 15.5), (18.0, 9.5)]),
        Icon::ArrowUp => {
            g.line(&[(12.0, 19.5), (12.0, 5.0)]);
            g.line(&[(6.0, 11.0), (12.0, 5.0), (18.0, 11.0)]);
        }
        Icon::Refresh => {
            g.arc(12.0, 12.0, 8.0, -60.0, 230.0);
            g.line(&[(16.0, 3.0), (16.3, 5.2), (14.0, 5.6)]);
            g.line(&[(19.5, 3.5), (16.3, 5.2), (17.8, 8.5)]);
        }
        Icon::Upload => {
            g.line(&[(12.0, 15.0), (12.0, 3.5)]);
            g.line(&[(7.0, 8.5), (12.0, 3.5), (17.0, 8.5)]);
            g.line(&[(3.5, 15.5), (3.5, 20.5), (20.5, 20.5), (20.5, 15.5)]);
        }
        Icon::Download => {
            g.line(&[(12.0, 3.5), (12.0, 15.0)]);
            g.line(&[(7.0, 10.0), (12.0, 15.0), (17.0, 10.0)]);
            g.line(&[(3.5, 15.5), (3.5, 20.5), (20.5, 20.5), (20.5, 15.5)]);
        }
        Icon::Trash => {
            g.line(&[(3.5, 6.5), (20.5, 6.5)]);
            g.round(&[(5.5, 6.5), (18.5, 6.5), (17.5, 21.0), (6.5, 21.0)], 1.5, true);
            g.line(&[(9.0, 6.5), (9.5, 3.0), (14.5, 3.0), (15.0, 6.5)]);
            g.line(&[(10.0, 11.0), (10.0, 17.0)]);
            g.line(&[(14.0, 11.0), (14.0, 17.0)]);
        }
        Icon::Pencil => {
            g.round(&[(16.5, 3.5), (20.5, 7.5), (8.5, 19.5), (3.5, 20.5), (4.5, 15.5)], 1.0, true);
            g.line(&[(14.0, 6.0), (18.0, 10.0)]);
        }
        Icon::Save => {
            g.round(&[(3.5, 3.5), (16.5, 3.5), (20.5, 7.5), (20.5, 20.5), (3.5, 20.5)], 2.0, true);
            g.line(&[(7.5, 20.5), (7.5, 13.5), (16.5, 13.5), (16.5, 20.5)]);
            g.line(&[(7.5, 3.5), (7.5, 8.0), (14.5, 8.0)]);
        }
        Icon::Power => {
            g.arc(12.0, 13.0, 8.0, -50.0, 230.0);
            g.line(&[(12.0, 2.5), (12.0, 11.5)]);
        }
        Icon::Server => {
            g.rrect(3.0, 3.5, 21.0, 10.5, 2.0);
            g.rrect(3.0, 13.5, 21.0, 20.5, 2.0);
            g.dot(7.0, 7.0, 1.2);
            g.dot(7.0, 17.0, 1.2);
            g.line(&[(11.0, 7.0), (17.0, 7.0)]);
            g.line(&[(11.0, 17.0), (15.0, 17.0)]);
        }
        Icon::Lock => {
            g.rrect(4.5, 10.5, 19.5, 21.0, 2.0);
            g.line(&[(8.0, 10.5), (8.0, 7.0)]);
            g.arc(12.0, 7.0, 4.0, 180.0, 360.0);
            g.line(&[(16.0, 7.0), (16.0, 10.5)]);
        }
        Icon::Unlock => {
            g.rrect(4.5, 10.5, 19.5, 21.0, 2.0);
            g.line(&[(8.0, 10.5), (8.0, 7.0)]);
            g.arc(12.0, 7.0, 4.0, 180.0, 330.0);
        }
        Icon::Eye => {
            g.round(&[(2.0, 12.0), (12.0, 5.0), (22.0, 12.0), (12.0, 19.0)], 5.0, true);
            g.circle(12.0, 12.0, 3.0);
        }
        Icon::Play => g.round(&[(7.0, 4.5), (19.0, 12.0), (7.0, 19.5)], 1.5, true),
        Icon::Stop => g.rrect(6.0, 6.0, 18.0, 18.0, 2.0),
        Icon::Sparkles => {
            g.round(&[(10.0, 3.0), (12.0, 9.0), (18.0, 11.0), (12.0, 13.0), (10.0, 19.0), (8.0, 13.0), (2.0, 11.0), (8.0, 9.0)], 0.8, true);
            g.line(&[(19.0, 2.5), (19.0, 6.5)]);
            g.line(&[(17.0, 4.5), (21.0, 4.5)]);
            g.line(&[(19.0, 17.5), (19.0, 21.0)]);
            g.line(&[(17.25, 19.25), (20.75, 19.25)]);
        }
        Icon::Link => {
            g.round(&[(10.0, 14.0), (8.0, 16.0), (4.5, 12.5), (9.0, 8.0), (11.0, 10.0)], 2.5, false);
            g.round(&[(14.0, 10.0), (16.0, 8.0), (19.5, 11.5), (15.0, 16.0), (13.0, 14.0)], 2.5, false);
            g.line(&[(9.5, 14.5), (14.5, 9.5)]);
        }
        Icon::Home => {
            g.round(&[(3.0, 10.0), (12.0, 3.0), (21.0, 10.0), (21.0, 20.5), (3.0, 20.5)], 2.0, true);
            g.line(&[(9.5, 20.5), (9.5, 14.0), (14.5, 14.0), (14.5, 20.5)]);
        }
        Icon::More => {
            for x in [5.0, 12.0, 19.0] {
                g.dot(x, 12.0, 1.6);
            }
        }
        Icon::Alert => {
            g.round(&[(12.0, 3.0), (22.0, 20.5), (2.0, 20.5)], 2.0, true);
            g.line(&[(12.0, 9.5), (12.0, 14.0)]);
            g.dot(12.0, 17.2, 1.2);
        }
        Icon::Bell => {
            g.round(&[(6.0, 16.5), (6.0, 10.0), (12.0, 4.0), (18.0, 10.0), (18.0, 16.5), (20.0, 18.0), (4.0, 18.0)], 3.5, true);
            g.line(&[(10.0, 21.0), (14.0, 21.0)]);
        }
        Icon::Copy => {
            g.rrect(8.5, 8.5, 20.5, 20.5, 2.0);
            g.round(&[(15.5, 8.5), (15.5, 3.5), (3.5, 3.5), (3.5, 15.5), (8.5, 15.5)], 2.0, false);
        }
        Icon::Key => {
            g.circle(7.5, 15.5, 4.5);
            g.line(&[(10.8, 12.2), (20.5, 2.5)]);
            g.line(&[(16.0, 7.0), (19.0, 10.0)]);
            g.line(&[(18.5, 4.5), (21.0, 7.0)]);
        }
        Icon::Star => {
            let mut pts = Vec::new();
            for i in 0..10 {
                let a = (-90.0 + i as f32 * 36.0_f32).to_radians();
                let r = if i % 2 == 0 { 9.5 } else { 4.2 };
                pts.push((12.0 + r * a.cos(), 12.6 + r * a.sin()));
            }
            g.round(&pts, 0.8, true);
        }
        Icon::Filter => g.round(&[(3.0, 4.5), (21.0, 4.5), (14.0, 12.5), (14.0, 19.5), (10.0, 21.0), (10.0, 12.5)], 1.2, true),
        Icon::Plug => {
            g.line(&[(9.0, 2.5), (9.0, 7.0)]);
            g.line(&[(15.0, 2.5), (15.0, 7.0)]);
            g.round(&[(6.0, 7.0), (18.0, 7.0), (18.0, 12.0), (12.0, 17.0), (6.0, 12.0)], 2.5, true);
            g.line(&[(12.0, 17.0), (12.0, 21.5)]);
        }
        Icon::Disk => {
            g.rrect(2.5, 13.0, 21.5, 20.0, 2.0);
            g.line(&[(2.5, 13.0), (6.0, 4.5), (18.0, 4.5), (21.5, 13.0)]);
            g.dot(17.0, 16.5, 1.2);
        }
        Icon::Network => {
            g.line(&[(7.0, 3.5), (7.0, 17.5)]);
            g.line(&[(3.5, 14.0), (7.0, 17.5), (10.5, 14.0)]);
            g.line(&[(17.0, 20.5), (17.0, 6.5)]);
            g.line(&[(13.5, 10.0), (17.0, 6.5), (20.5, 10.0)]);
        }
        Icon::Thermometer => {
            g.round(&[(10.0, 14.0), (10.0, 4.5), (14.0, 4.5), (14.0, 14.0)], 2.0, false);
            g.circle(12.0, 17.0, 4.0);
        }
        Icon::Gauge => {
            g.arc(12.0, 14.0, 9.0, 160.0, 380.0);
            g.line(&[(12.0, 14.0), (16.5, 9.0)]);
            g.dot(12.0, 14.0, 1.4);
        }
        Icon::Info => {
            g.circle(12.0, 12.0, 9.5);
            g.line(&[(12.0, 11.0), (12.0, 16.5)]);
            g.dot(12.0, 7.8, 1.2);
        }
        Icon::Split => {
            g.rrect(3.0, 4.0, 21.0, 20.0, 2.0);
            g.line(&[(12.0, 4.0), (12.0, 20.0)]);
        }
    }
}

/// The app logo: a violet rounded square with a `>_` prompt.
pub fn logo(painter: &Painter, rect: Rect) {
    let size = rect.width().min(rect.height());
    let s = size / 32.0;
    let o = rect.center() - Vec2::splat(size / 2.0);
    painter.rect_filled(Rect::from_min_size(o, Vec2::splat(size)), 7.0 * s, super::theme::ACCENT);
    let stroke = Stroke::new(2.6 * s, super::theme::ACCENT_INK);
    let p = |x: f32, y: f32| o + vec2(x, y) * s;
    painter.add(Shape::Path(PathShape::line(vec![p(9.0, 11.0), p(14.0, 16.0), p(9.0, 21.0)], stroke)));
    painter.line_segment([p(17.0, 21.0), p(23.0, 21.0)], stroke);
    // Round caps.
    for (x, y) in [(9.0, 11.0), (9.0, 21.0), (17.0, 21.0), (23.0, 21.0)] {
        painter.circle_filled(p(x, y), 1.3 * s, super::theme::ACCENT_INK);
    }
}

/// The logo as window icon pixels.
pub fn logo_rgba(size: u32) -> Vec<u8> {
    let mut px = vec![0u8; (size * size * 4) as usize];
    let s = size as f32 / 32.0;
    let seg = |px_x: f32, px_y: f32, a: (f32, f32), b: (f32, f32)| -> f32 {
        let (ax, ay, bx, by) = (a.0 * s, a.1 * s, b.0 * s, b.1 * s);
        let (dx, dy) = (bx - ax, by - ay);
        let t = (((px_x - ax) * dx + (px_y - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
        ((px_x - ax - t * dx).powi(2) + (px_y - ay - t * dy).powi(2)).sqrt()
    };
    for y in 0..size {
        for x in 0..size {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let half = size as f32 / 2.0;
            let r = 7.0 * s;
            let qx = (fx - half).abs() - (half - r);
            let qy = (fy - half).abs() - (half - r);
            let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r;
            let cover = (0.5 - dist).clamp(0.0, 1.0);
            let line = [((9.0, 11.0), (14.0, 16.0)), ((14.0, 16.0), (9.0, 21.0)), ((17.0, 21.0), (23.0, 21.0))]
                .iter()
                .map(|&(a, b)| seg(fx, fy, a, b))
                .fold(f32::MAX, f32::min);
            let ink = (0.5 - (line - 1.3 * s)).clamp(0.0, 1.0);
            let (r0, g0, b0) = (0x8b as f32, 0x5c as f32, 0xf6 as f32);
            let (r1, g1, b1) = (0x0b as f32, 0x06 as f32, 0x16 as f32);
            let i = ((y * size + x) * 4) as usize;
            px[i] = (r0 + (r1 - r0) * ink) as u8;
            px[i + 1] = (g0 + (g1 - g0) * ink) as u8;
            px[i + 2] = (b0 + (b1 - b0) * ink) as u8;
            px[i + 3] = (cover * 255.0) as u8;
        }
    }
    px
}

/// An icon as a plain widget (no background).
pub fn show(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint(ui.painter(), rect, icon, color);
    response
}

pub fn at(painter: &Painter, center: Pos2, size: f32, icon: Icon, color: Color32) {
    paint(painter, Rect::from_center_size(center, Vec2::splat(size)), icon, color);
}

