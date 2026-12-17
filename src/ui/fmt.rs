//! Number and time formatting for display.

pub fn bytes(n: f64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut value = n.max(0.0);
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value < 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.0} {}", UNITS[unit])
    }
}

pub fn rate(n: f64) -> String {
    format!("{}/s", bytes(n))
}

pub fn duration(seconds: u64) -> String {
    let (d, h, m) = (seconds / 86400, (seconds % 86400) / 3600, (seconds % 3600) / 60);
    if d > 0 && h > 0 && d < 7 {
        format!("{d}d {h}h")
    } else if d > 0 {
        format!("{d}d")
    } else if h > 0 && m > 0 {
        format!("{h}h {m}m")
    } else if h > 0 {
        format!("{h}h")
    } else if m > 0 {
        format!("{m}m")
    } else {
        format!("{seconds}s")
    }
}

pub fn ago(ms: u64) -> String {
    let now = crate::store::now_ms();
    let secs = now.saturating_sub(ms) / 1000;
    if secs < 45 {
        "just now".into()
    } else {
        format!("{} ago", duration(secs))
    }
}

/// Local wall-clock time as HH:MM:SS for a Unix time in ms.
pub fn clock(ms: u64) -> String {
    let secs = (ms / 1000) as i64 + local_offset_seconds();
    let day = secs.rem_euclid(86400);
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}

/// Local date and time, YYYY-MM-DD HH:MM.
pub fn datetime(secs: u64) -> String {
    let t = secs as i64 + local_offset_seconds();
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(windows)]
fn local_offset_seconds() -> i64 {
    use std::sync::OnceLock;
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        #[repr(C)]
        struct TimeZoneInformation {
            bias: i32,
            rest: [u8; 168],
        }
        extern "system" {
            fn GetTimeZoneInformation(info: *mut TimeZoneInformation) -> u32;
        }
        let mut info = TimeZoneInformation { bias: 0, rest: [0; 168] };
        // SAFETY: the struct is large enough for TIME_ZONE_INFORMATION (172 bytes).
        let kind = unsafe { GetTimeZoneInformation(&mut info) };
        // Bias excludes daylight saving; add the daylight bias when it is in effect.
        let daylight_bias = i32::from_le_bytes([info.rest[164], info.rest[165], info.rest[166], info.rest[167]]);
        let standard_bias = i32::from_le_bytes([info.rest[80], info.rest[81], info.rest[82], info.rest[83]]);
        let bias = info.bias + if kind == 2 { daylight_bias } else { standard_bias };
        -(bias as i64) * 60
    })
}

#[cfg(unix)]
fn local_offset_seconds() -> i64 {
    use std::sync::OnceLock;
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as libc::time_t).unwrap_or(0);
        // SAFETY: localtime_r only writes into the struct we hand it.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
            return 0;
        }
        tm.tm_gmtoff as i64
    })
}

#[cfg(not(any(windows, unix)))]
fn local_offset_seconds() -> i64 {
    0
}

/// The key that goes with letter shortcuts: Cmd on macOS, Ctrl elsewhere.
pub const MOD: &str = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };

pub fn percent(v: f64) -> String {
    if v < 10.0 && v > 0.0 {
        format!("{v:.1}%")
    } else {
        format!("{v:.0}%")
    }
}

pub fn number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(bytes(0.0), "0 B");
        assert_eq!(bytes(1536.0), "1.5 KB");
        assert_eq!(bytes(50.0 * 1024.0 * 1024.0), "50 MB");
        assert_eq!(duration(90061), "1d 1h");
        assert_eq!(number(1234567), "1,234,567");
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19723), (2024, 1, 1));
    }
}
