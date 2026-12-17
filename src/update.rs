//! Updates from the project's own GitHub releases.
//!
//! Checking reads one small JSON answer from the GitHub API, and only if
//! "Check for updates" is on. Nothing is downloaded until the user presses
//! Update. Then the new version is fetched from this project's release page,
//! compared with the size and SHA-256 that GitHub lists for it, and put in
//! place of the old one. If anything is off, the old version stays.

use std::path::{Path, PathBuf};

use crate::brand::APP_NAME;

pub const REPOSITORY: &str = "ONCExDEV/vps-studio";
pub const RELEASES_PAGE: &str = "https://github.com/ONCExDEV/vps-studio/releases/latest";

pub type Version = (u32, u32, u32);

pub fn parse(v: &str) -> Option<Version> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.');
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

pub fn current() -> Version {
    parse(env!("CARGO_PKG_VERSION")).unwrap_or((0, 0, 0))
}

pub fn show(v: Version) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

/// What the Update button downloads on this system.
#[cfg(windows)]
const ASSET: &str = "VPS-Studio.exe";
#[cfg(target_os = "linux")]
const ASSET: &str = "VPS-Studio-linux-x86_64.tar.gz";
#[cfg(target_os = "macos")]
const ASSET: &str = "VPS-Studio-macos.zip";

/// The program inside the Linux and macOS downloads.
#[cfg(unix)]
const PROGRAM: &str = "vps-studio";

/// Far more than a release will ever be.
const MAX_DOWNLOAD: usize = 160 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    pub version: String,
    /// The file to install, if this release has one that can be checked.
    pub file: Option<Download>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Download {
    url: String,
    sha256: String,
    size: usize,
}

/// GET over https. `redirects` are only followed to other https addresses.
#[cfg(unix)]
fn get(host: &str, path: &str, limit: usize, redirects: bool) -> Result<(u16, Vec<u8>), String> {
    // curl is part of macOS and of practically every Linux system, so the app
    // does not have to carry its own encryption code for this.
    let mut c = std::process::Command::new("curl");
    c.args(["--silent", "--proto", "=https", "--connect-timeout", "15", "--max-time", "600"]);
    c.args(["--max-filesize", &limit.to_string(), "--user-agent", concat!("VPS-Studio/", env!("CARGO_PKG_VERSION"))]);
    if redirects {
        c.args(["--location", "--max-redirs", "5", "--proto-redir", "=https"]);
    }
    let out = c.args(["--write-out", "\n%{http_code}"]).arg(format!("https://{host}{path}")).output().map_err(|_| "The program \"curl\" is needed for this.".to_string())?;
    if !out.status.success() {
        return Err("Could not reach GitHub. Check your internet connection.".into());
    }
    let cut = out.stdout.iter().rposition(|b| *b == b'\n').ok_or("Unreadable answer from GitHub.")?;
    let status = std::str::from_utf8(&out.stdout[cut + 1..]).ok().and_then(|s| s.parse().ok()).ok_or("Unreadable answer from GitHub.")?;
    let mut body = out.stdout;
    body.truncate(cut);
    Ok((status, body))
}

#[cfg(windows)]
use winhttp::get;

#[cfg(windows)]
mod winhttp {
    use std::ffi::c_void;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Networking::WinHttp::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Closes a WinHTTP handle when dropped.
    struct Handle(*mut c_void);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the handle came from WinHTTP and is closed once.
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    pub fn get(host: &str, path: &str, limit: usize, redirects: bool) -> Result<(u16, Vec<u8>), String> {
        // SAFETY: plain WinHTTP calls; every buffer outlives the call it is passed to.
        unsafe {
            let agent = wide(&format!("VPS-Studio/{}", env!("CARGO_PKG_VERSION")));
            let session = Handle(WinHttpOpen(PCWSTR(agent.as_ptr()), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0));
            if session.0.is_null() {
                return Err("Could not start a network session.".into());
            }
            let _ = WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 60_000);
            let whost = wide(host);
            let conn = Handle(WinHttpConnect(session.0, PCWSTR(whost.as_ptr()), INTERNET_DEFAULT_HTTPS_PORT, 0));
            if conn.0.is_null() {
                return Err("Could not connect to GitHub.".into());
            }
            let wpath = wide(path);
            let req = Handle(WinHttpOpenRequest(conn.0, w!("GET"), PCWSTR(wpath.as_ptr()), PCWSTR::null(), PCWSTR::null(), std::ptr::null_mut(), WINHTTP_FLAG_SECURE));
            if req.0.is_null() {
                return Err("Could not start the request.".into());
            }
            let policy = if redirects { WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP } else { WINHTTP_OPTION_REDIRECT_POLICY_NEVER };
            let policy = policy.to_ne_bytes();
            let _ = WinHttpSetOption(Some(req.0), WINHTTP_OPTION_REDIRECT_POLICY, Some(&policy));
            WinHttpSendRequest(req.0, None, None, 0, 0, 0).map_err(|_| "Could not reach GitHub. Check your internet connection.".to_string())?;
            WinHttpReceiveResponse(req.0, std::ptr::null_mut()).map_err(|_| "GitHub did not answer.".to_string())?;

            let mut status: u32 = 0;
            let mut len = std::mem::size_of::<u32>() as u32;
            WinHttpQueryHeaders(req.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, PCWSTR::null(), Some(&mut status as *mut u32 as *mut c_void), &mut len, std::ptr::null_mut())
                .map_err(|_| "Unreadable answer from GitHub.".to_string())?;

            let mut body = Vec::new();
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                let mut read = 0u32;
                WinHttpReadData(req.0, chunk.as_mut_ptr() as *mut c_void, chunk.len() as u32, &mut read).map_err(|_| "The download was interrupted.".to_string())?;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read as usize]);
                if body.len() > limit {
                    return Err("Unexpected answer from GitHub.".into());
                }
            }
            Ok((status as u16, body))
        }
    }
}

/// The newest version on GitHub, if it is newer than this one.
pub fn check() -> Result<Option<Release>, String> {
    let (status, body) = get("api.github.com", &format!("/repos/{REPOSITORY}/releases/latest"), 2 * 1024 * 1024, false)?;
    match status {
        200 => read_release(&body, ASSET).map(|(v, r)| (v > current()).then_some(r)),
        404 => Ok(None),
        _ => Err(format!("GitHub answered with status {status}.")),
    }
}

fn read_release(body: &[u8], asset: &str) -> Result<(Version, Release), String> {
    let json: serde_json::Value = serde_json::from_slice(body).map_err(|_| "Unexpected answer from GitHub.".to_string())?;
    let tag = json["tag_name"].as_str().ok_or("Unexpected answer from GitHub.")?;
    let version = parse(tag).ok_or_else(|| format!("Unexpected version \"{tag}\" on GitHub."))?;
    let file = json["assets"].as_array().and_then(|all| all.iter().find(|a| a["name"] == asset)).and_then(|a| {
        let url = a["browser_download_url"].as_str()?;
        let sha256 = a["digest"].as_str()?.strip_prefix("sha256:")?.to_lowercase();
        let size = a["size"].as_u64()? as usize;
        // Only files of this project's own releases.
        let ours = url.starts_with(&format!("https://github.com/{REPOSITORY}/releases/download/"));
        (ours && sha256.len() == 64 && (1..=MAX_DOWNLOAD).contains(&size)).then(|| Download { url: url.to_string(), sha256, size })
    });
    Ok((version, Release { version: show(version), file }))
}

fn sha256(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Is this exactly the file GitHub lists for the release?
fn verify(file: &Download, data: &[u8]) -> Result<(), String> {
    if data.len() != file.size || sha256(data) != file.sha256 {
        return Err("The download did not match the one on GitHub, so nothing was changed.".into());
    }
    Ok(())
}

/// Downloads, checks and installs the new version. Returns the program to
/// start. Nothing is touched when a step before the swap fails.
pub fn install(file: &Download) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let path = file.url.strip_prefix("https://github.com").ok_or("Unexpected download address.")?;
    let (status, data) = get("github.com", path, MAX_DOWNLOAD, true)?;
    if status != 200 {
        return Err(format!("GitHub answered with status {status}."));
    }
    verify(file, &data)?;
    put_in_place(&exe, &data)?;
    Ok(exe)
}

fn beside(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(ext);
    s.into()
}

fn no_access(e: std::io::Error) -> String {
    format!("{APP_NAME} can't change its own folder ({e}). Download the new version by hand.")
}

/// Swaps `old` for `new`; puts the old one back if that fails.
#[cfg(not(target_os = "linux"))]
fn swap(old: &Path, new: &Path) -> Result<(), String> {
    let aside = beside(old, ".old");
    let _ = if aside.is_dir() { std::fs::remove_dir_all(&aside) } else { std::fs::remove_file(&aside) };
    std::fs::rename(old, &aside).map_err(no_access)?;
    std::fs::rename(new, old).map_err(|e| {
        let _ = std::fs::rename(&aside, old);
        no_access(e)
    })
}

#[cfg(windows)]
fn put_in_place(exe: &Path, data: &[u8]) -> Result<(), String> {
    if !data.starts_with(b"MZ") {
        return Err("The download is not a Windows program.".into());
    }
    let new = beside(exe, ".download");
    std::fs::write(&new, data).map_err(no_access)?;
    // Windows lets a running program be renamed, not overwritten. The old one
    // is removed by `clean_up` when the new version starts.
    swap(exe, &new).inspect_err(|_| {
        let _ = std::fs::remove_file(&new);
    })
}

#[cfg(target_os = "linux")]
fn put_in_place(exe: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let (pack, new) = (beside(exe, ".tar.gz.download"), beside(exe, ".download"));
    std::fs::write(&pack, data).map_err(no_access)?;
    let out = std::process::Command::new("tar").args(["-xzOf"]).arg(&pack).arg(PROGRAM).output();
    let _ = std::fs::remove_file(&pack);
    let program = out.map_err(|_| "The program \"tar\" is needed for this.".to_string())?.stdout;
    if !program.starts_with(b"\x7fELF") {
        return Err("The download is not a Linux program.".into());
    }
    // A running program may be replaced by a rename on Linux.
    let done = std::fs::write(&new, program)
        .and_then(|_| std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)))
        .and_then(|_| std::fs::rename(&new, exe));
    done.map_err(|e| {
        let _ = std::fs::remove_file(&new);
        no_access(e)
    })
}

#[cfg(target_os = "macos")]
fn put_in_place(exe: &Path, data: &[u8]) -> Result<(), String> {
    // The whole app bundle is replaced, not only the program inside it.
    let app = exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")).ok_or(format!("This copy is not inside {APP_NAME}.app. Download the new version by hand."))?;
    if app.components().any(|c| c.as_os_str() == "AppTranslocation") {
        return Err(format!("Move {APP_NAME} to your Applications folder first, then update."));
    }
    let (pack, dir) = (beside(app, ".zip.download"), beside(app, ".download"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::write(&pack, data).map_err(no_access)?;
    let unpacked = std::process::Command::new("ditto").args(["-xk"]).arg(&pack).arg(&dir).status().is_ok_and(|s| s.success());
    let _ = std::fs::remove_file(&pack);
    let new = dir.join(format!("{APP_NAME}.app"));
    let result = if unpacked && new.join("Contents/MacOS").join(PROGRAM).is_file() { swap(app, &new) } else { Err("The download could not be unpacked.".into()) };
    let _ = std::fs::remove_dir_all(&dir);
    if result.is_ok() {
        let _ = std::fs::remove_dir_all(beside(app, ".old"));
    }
    result
}

/// Starts the new version. It waits a moment so this one can close first;
/// the caller closes its window right after this.
pub fn restart(exe: &Path) -> Result<(), String> {
    std::process::Command::new(exe).args(["--delay", "1500"]).spawn().map(|_| ()).map_err(|e| format!("The new version is installed but could not be started ({e}). Start {APP_NAME} again."))
}

/// Removes what an update leaves behind.
pub fn clean_up() {
    let Ok(exe) = std::env::current_exe() else { return };
    for ext in [".old", ".download"] {
        let _ = std::fs::remove_file(beside(&exe, ext));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = r#"{"tag_name": "v9.1.2", "assets": [
        {"name": "other.zip", "digest": "sha256:00", "size": 1, "browser_download_url": "https://example.com/other.zip"},
        {"name": "app", "digest": "sha256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", "size": 3,
         "browser_download_url": "https://github.com/ONCExDEV/vps-studio/releases/download/v9.1.2/app"}]}"#;

    #[test]
    fn versions_are_read_and_compared() {
        assert_eq!(parse("v2.10.3"), Some((2, 10, 3)));
        assert_eq!(parse("2.0.0-beta.1"), Some((2, 0, 0)));
        assert_eq!(parse("two"), None);
        assert!(parse("v2.0.10").unwrap() > parse("v2.0.9").unwrap());
        assert_eq!(show(current()), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn only_the_right_file_is_accepted() {
        let (v, r) = read_release(ANSWER.as_bytes(), "app").unwrap();
        assert_eq!((v, r.version.as_str()), ((9, 1, 2), "9.1.2"));
        let f = r.file.unwrap();
        assert!(verify(&f, b"abc").is_ok());
        assert!(verify(&f, b"abd").is_err(), "changed on the way");
        assert!(verify(&f, b"abcd").is_err());
    }

    #[test]
    fn files_from_elsewhere_or_without_a_checksum_are_refused() {
        assert!(read_release(ANSWER.as_bytes(), "other.zip").unwrap().1.file.is_none());
        assert!(read_release(ANSWER.as_bytes(), "missing").unwrap().1.file.is_none());
        let elsewhere = ANSWER.replace("github.com/ONCExDEV", "github.com/someone");
        assert!(read_release(elsewhere.as_bytes(), "app").unwrap().1.file.is_none());
        let unchecked = ANSWER.replace("sha256:BA", "md5:BA");
        assert!(read_release(unchecked.as_bytes(), "app").unwrap().1.file.is_none());
        assert!(read_release(b"<html>", "app").is_err());
    }

    /// A folder for one test, and a way to run a program in it.
    #[cfg(unix)]
    fn workshop(name: &str) -> (PathBuf, impl Fn(&[&str])) {
        let dir = std::env::temp_dir().join(format!("vps-studio-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = dir.clone();
        (dir, move |cmd| assert!(std::process::Command::new(cmd[0]).args(&cmd[1..]).current_dir(&at).status().unwrap().success()))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_new_program_takes_the_place_of_the_old_one() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, run) = workshop("update-test");
        let exe = dir.join("my vps studio");
        std::fs::write(&exe, "old").unwrap();
        assert!(put_in_place(&exe, b"<html>").is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"old");
        std::fs::write(dir.join(PROGRAM), b"\x7fELF new").unwrap();
        run(&["tar", "-czf", "new.tar.gz", PROGRAM]);
        put_in_place(&exe, &std::fs::read(dir.join("new.tar.gz")).unwrap()).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"\x7fELF new");
        assert_eq!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "nothing is left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_new_app_takes_the_place_of_the_old_one() {
        let (dir, run) = workshop("update-test");
        let bundle = format!("{APP_NAME}.app");
        let program = format!("{bundle}/Contents/MacOS/{PROGRAM}");
        std::fs::create_dir_all(dir.join(&program).parent().unwrap()).unwrap();
        std::fs::write(dir.join(&program), "new").unwrap();
        run(&["ditto", "-ck", "--keepParent", &bundle, "new.zip"]);
        std::fs::write(dir.join(&program), "old").unwrap();
        assert!(put_in_place(&dir.join(&program), b"<html>").is_err());
        assert_eq!(std::fs::read(dir.join(&program)).unwrap(), b"old");
        put_in_place(&dir.join(&program), &std::fs::read(dir.join("new.zip")).unwrap()).unwrap();
        assert_eq!(std::fs::read(dir.join(&program)).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "nothing is left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn the_new_program_takes_the_place_of_the_old_one() {
        let dir = std::env::temp_dir().join(format!("vps-studio-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("VPS-Studio.exe");
        std::fs::write(&exe, b"MZ old").unwrap();
        assert!(put_in_place(&exe, b"<html>").is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ old");
        for new in [b"MZ new", b"MZ 3rd"] {
            put_in_place(&exe, new).unwrap();
            assert_eq!(std::fs::read(&exe).unwrap(), new);
        }
        for ext in [".old", ".download"] {
            let _ = std::fs::remove_file(beside(&exe, ext));
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "nothing is left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
