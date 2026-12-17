//! Desktop and Start menu shortcuts.
//!
//! Nothing here runs by itself: shortcuts are only created when the user asks
//! for it (the welcome question or Settings). Reading is used to tell whether
//! a shortcut already opens this program, or still opens another copy (for
//! example an older download saved as `VPS-Studio (1).exe`).

use std::path::{Path, PathBuf};

use crate::brand::APP_NAME;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Place {
    Desktop,
    /// The Start menu on Windows, the applications menu on Linux.
    Menu,
}

pub const PLACES: [Place; 2] = [Place::Desktop, Place::Menu];

impl Place {
    pub fn label(self) -> &'static str {
        match self {
            Place::Desktop => "Desktop",
            Place::Menu if cfg!(windows) => "Start menu",
            Place::Menu => "Applications menu",
        }
    }
}

/// macOS apps live in Applications and need no shortcut.
pub const SUPPORTED: bool = cfg!(any(windows, target_os = "linux"));

/// The shortcuts in one place that belong to this app.
#[derive(Default, Clone, Debug)]
pub struct Found {
    /// Shortcuts that open this program.
    pub current: Vec<PathBuf>,
    /// Shortcuts that open another copy of the app.
    pub other_copy: Vec<PathBuf>,
}

#[cfg(windows)]
use windows_links::*;

/// Windows .lnk files.
#[cfg(windows)]
mod windows_links {
    use super::Place;
    use std::path::{Path, PathBuf};
    use windows::core::{Interface, GUID, PCWSTR};
    use windows::Win32::Foundation::TRUE;
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, STGM_READ};
    use windows::Win32::UI::Shell::{IShellLinkW, SHGetKnownFolderPath, ShellLink, FOLDERID_Desktop, FOLDERID_Programs, KF_FLAG_DEFAULT};

    pub const EXTENSION: &str = "lnk";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn com() {
        // SAFETY: initializing COM for this thread; already initialized is fine.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        }
    }

    fn known_folder(id: &GUID) -> Option<PathBuf> {
        // SAFETY: the returned string is freed with CoTaskMemFree as documented.
        unsafe {
            let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
            let s = p.to_string().ok();
            CoTaskMemFree(Some(p.0 as *const _));
            s.map(PathBuf::from)
        }
    }

    pub fn folder(place: Place) -> Option<PathBuf> {
        match place {
            Place::Desktop => known_folder(&FOLDERID_Desktop),
            Place::Menu => known_folder(&FOLDERID_Programs),
        }
    }

    fn shell_link() -> Result<IShellLinkW, String> {
        com();
        // SAFETY: creating the documented ShellLink COM object.
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }.map_err(|e| format!("Windows could not make a shortcut ({e})."))
    }

    /// The program a .lnk file opens.
    pub fn target(lnk: &Path) -> Option<String> {
        let link = shell_link().ok()?;
        // SAFETY: buffers outlive the calls they are passed to.
        unsafe {
            let file: IPersistFile = link.cast().ok()?;
            let w = wide(&lnk.display().to_string());
            file.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
            let mut buf = [0u16; 1024];
            link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
            let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            (n > 0).then(|| String::from_utf16_lossy(&buf[..n]))
        }
    }

    /// Writes `lnk` so it opens `exe`. Replaces the file if it exists.
    pub fn write(lnk: &Path, exe: &Path) -> Result<(), String> {
        let link = shell_link()?;
        let exe_w = wide(&exe.display().to_string());
        let dir_w = wide(&exe.parent().map(|d| d.display().to_string()).unwrap_or_default());
        let desc = wide("Control panel for your Linux servers");
        let lnk_w = wide(&lnk.display().to_string());
        // SAFETY: buffers outlive the calls they are passed to.
        unsafe {
            link.SetPath(PCWSTR(exe_w.as_ptr())).map_err(|e| format!("Could not set the shortcut target ({e})."))?;
            let _ = link.SetWorkingDirectory(PCWSTR(dir_w.as_ptr()));
            let _ = link.SetDescription(PCWSTR(desc.as_ptr()));
            let _ = link.SetIconLocation(PCWSTR(exe_w.as_ptr()), 0);
            let file: IPersistFile = link.cast().map_err(|e| e.to_string())?;
            file.Save(PCWSTR(lnk_w.as_ptr()), TRUE).map_err(|e| format!("Could not save the shortcut ({e})."))?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
use linux_links::*;

/// Linux .desktop files.
#[cfg(target_os = "linux")]
mod linux_links {
    use super::Place;
    use std::path::{Path, PathBuf};

    pub const EXTENSION: &str = "desktop";

    fn home() -> PathBuf {
        dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"))
    }

    fn xdg(var: &str, fallback: &str) -> PathBuf {
        std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| home().join(fallback))
    }

    /// The desktop folder has a translated name on many systems.
    fn desktop_folder() -> Option<PathBuf> {
        let text = std::fs::read_to_string(xdg("XDG_CONFIG_HOME", ".config").join("user-dirs.dirs")).unwrap_or_default();
        let named = text.lines().find_map(|l| l.trim().strip_prefix("XDG_DESKTOP_DIR=")).map(|v| v.trim_matches('"'));
        let dir = match named {
            Some(v) => v.strip_prefix("$HOME/").map(|r| home().join(r)).unwrap_or_else(|| PathBuf::from(v)),
            None => home().join("Desktop"),
        };
        dir.is_dir().then_some(dir)
    }

    pub fn folder(place: Place) -> Option<PathBuf> {
        match place {
            Place::Desktop => desktop_folder(),
            Place::Menu => Some(xdg("XDG_DATA_HOME", ".local/share").join("applications")),
        }
    }

    /// The text of a launcher file that starts `exe`.
    pub fn launcher(exe: &Path) -> String {
        // Two layers of escaping: for the command, and for the file itself.
        let mut path = String::new();
        for c in exe.display().to_string().chars() {
            match c {
                '"' | '`' | '$' | '\\' => path.extend(['\\', c]),
                '%' => path.push_str("%%"),
                _ => path.push(c),
            }
        }
        let path = path.replace('\\', "\\\\");
        format!("[Desktop Entry]\nType=Application\nName=VPS Studio\nComment=Control panel for your Linux servers\nExec=\"{path}\"\nIcon=vps-studio\nTerminal=false\nCategories=Network;System;\nStartupWMClass=vps-studio\n")
    }

    /// The program a launcher file starts.
    pub fn target(file: &Path) -> Option<String> {
        let text = std::fs::read_to_string(file).ok()?;
        let exec = text.lines().find_map(|l| l.strip_prefix("Exec="))?.trim().replace("\\\\", "\\");
        let Some(quoted) = exec.strip_prefix('"') else {
            return exec.split_whitespace().next().map(String::from);
        };
        let mut out = String::new();
        let mut it = quoted.chars();
        while let Some(c) = it.next() {
            match c {
                '"' => return Some(out),
                // Both mark that the next letter is meant as it is.
                '\\' | '%' => out.extend(it.next()),
                _ => out.push(c),
            }
        }
        None
    }

    /// Writes a launcher file, and the icon it shows.
    pub fn write(file: &Path, exe: &Path) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let write = || -> std::io::Result<()> {
            let icons = xdg("XDG_DATA_HOME", ".local/share").join("icons/hicolor/256x256/apps");
            std::fs::create_dir_all(&icons)?;
            std::fs::write(icons.join("vps-studio.png"), include_bytes!("../assets/icon-256.png"))?;
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(file, launcher(exe))?;
            // Desktops only open a launcher from the desktop if it may be run.
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755))
        };
        write().map_err(|e| format!("Could not save the shortcut ({e})."))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
use no_links::*;

/// On macOS the app simply lives in Applications.
#[cfg(not(any(windows, target_os = "linux")))]
mod no_links {
    use super::Place;
    use std::path::{Path, PathBuf};

    pub const EXTENSION: &str = "-";

    pub fn folder(_: Place) -> Option<PathBuf> {
        None
    }

    pub fn target(_: &Path) -> Option<String> {
        None
    }

    pub fn write(_: &Path, _: &Path) -> Result<(), String> {
        Err("Drag VPS Studio to Applications instead.".into())
    }
}

/// True when both paths name the same file. Resolves short (8.3) names such
/// as `RUNNER~1`, so `C:\Users\RUNNER~1\a.exe` matches `C:\Users\runneradmin\a.exe`.
pub fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x.as_os_str().to_string_lossy().to_lowercase() == y.as_os_str().to_string_lossy().to_lowercase(),
        _ => a.as_os_str().to_string_lossy().to_lowercase() == b.as_os_str().to_string_lossy().to_lowercase(),
    }
}

/// Is this a program name this app ships under? Only the native app's names
/// (`VPS-Studio.exe`, `vps-studio`), so shortcuts to other programs, such as
/// the older Electron app, are left alone.
fn is_app_exe(path: &str) -> bool {
    let name = Path::new(path).file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if cfg!(windows) {
        name.starts_with("vps-studio") && name.ends_with(".exe")
    } else {
        name.starts_with("vps-studio")
    }
}

/// Looks at the shortcuts directly in `dir`.
pub fn scan_dir(dir: &Path, exe: &Path) -> Found {
    let mut found = Found::default();
    let Ok(entries) = std::fs::read_dir(dir) else { return found };
    for e in entries.flatten() {
        let p = e.path();
        if !p.extension().map(|x| x.eq_ignore_ascii_case(EXTENSION)).unwrap_or(false) {
            continue;
        }
        let Some(t) = target(&p) else { continue };
        if same_file(Path::new(&t), exe) {
            found.current.push(p);
        } else if is_app_exe(&t) {
            found.other_copy.push(p);
        }
    }
    found
}

pub fn scan(place: Place, exe: &Path) -> Found {
    folder(place).map(|d| scan_dir(&d, exe)).unwrap_or_default()
}

/// Is there a shortcut in `place` that opens this program?
pub fn exists(place: Place) -> bool {
    std::env::current_exe().map(|exe| !scan(place, &exe).current.is_empty()).unwrap_or(false)
}

/// Makes `place` open this program: points shortcuts that open another copy
/// here, or creates a new one when there are none.
pub fn add(place: Place) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let found = scan(place, &exe);
    if !found.current.is_empty() {
        return Ok(());
    }
    if !found.other_copy.is_empty() {
        return found.other_copy.iter().try_for_each(|lnk| write(lnk, &exe));
    }
    let dir = folder(place).ok_or("Could not find the folder for the shortcut.")?;
    let name = if cfg!(windows) { APP_NAME.to_string() } else { "vps-studio".to_string() };
    write(&dir.join(format!("{name}.{EXTENSION}")), &exe)
}

/// Removes the shortcuts in `place` that open this program.
pub fn remove(place: Place) {
    let Ok(exe) = std::env::current_exe() else { return };
    for lnk in scan(place, &exe).current {
        let _ = std::fs::remove_file(lnk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_names() {
        if cfg!(windows) {
            assert!(is_app_exe(r"C:\Users\x\Downloads\VPS-Studio (1).exe"));
            assert!(is_app_exe(r"D:\Tools\vps-studio.exe"));
            assert!(!is_app_exe(r"C:\Users\x\AppData\Local\Programs\vps-studio-electron\VPS Studio.exe"));
            assert!(!is_app_exe(r"C:\Windows\notepad.exe"));
        } else {
            assert!(is_app_exe("/home/x/bin/vps-studio"));
            assert!(!is_app_exe("/usr/bin/ssh"));
        }
    }

    #[cfg(windows)]
    #[test]
    fn write_read_and_classify_shortcuts() {
        let dir = std::env::temp_dir().join(format!("vps-studio-shortcut-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let me = dir.join("VPS-Studio.exe");
        let old = dir.join("vps-studio (1).exe");
        for exe in [&me, &old] {
            std::fs::write(exe, b"MZ").unwrap();
        }
        write(&dir.join("mine.lnk"), &me).unwrap();
        write(&dir.join("old.lnk"), &old).unwrap();
        write(&dir.join("notepad.lnk"), Path::new(r"C:\Windows\notepad.exe")).unwrap();
        assert!(same_file(Path::new(&target(&dir.join("mine.lnk")).unwrap()), &me));

        let f = scan_dir(&dir, &me);
        assert_eq!((f.current.len(), f.other_copy.len()), (1, 1), "notepad is not ours");
        write(&f.other_copy[0], &me).unwrap();
        let f = scan_dir(&dir, &me);
        assert_eq!((f.current.len(), f.other_copy.len()), (2, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn launcher_round_trips_odd_paths() {
        let exe = Path::new("/home/me/My \"Apps\"/100% $real/vps-studio");
        let dir = std::env::temp_dir().join(format!("vps-studio-launcher-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("vps-studio.desktop");
        std::fs::write(&file, launcher(exe)).unwrap();
        assert_eq!(target(&file).as_deref(), Some(exe.to_str().unwrap()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
