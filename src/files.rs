//! Files over SFTP: browsing, editing, and transfers with progress.
//!
//! Saving is atomic: the new content goes to a temporary file next to the
//! original, gets the original's mode and owner, and then replaces it. A
//! dropped connection halfway never leaves a half-written file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{AppError, AppResult};
use crate::ssh::{shell_quote, SshConnection};

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub name: String,
    pub path: String,
    /// file, dir, link, other
    pub kind: String,
    /// For links: what they point to (file, dir, broken).
    pub target_kind: Option<String>,
    pub size: u64,
    pub modified: Option<u64>,
    pub mode: u32,
    pub permissions: String,
    pub owner: String,
    pub group: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<Entry>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TextFile {
    pub path: String,
    pub size: u64,
    pub binary: bool,
    pub content: String,
    pub modified: Option<u64>,
    pub writable: bool,
}

pub async fn open(ssh: &SshConnection) -> AppResult<SftpSession> {
    let channel = ssh.open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    let session = SftpSession::new(channel.into_stream()).await.map_err(|e| AppError::msg(format!("SFTP is not available on this server: {e}")))?;
    session.set_timeout(60);
    Ok(session)
}

pub fn normalize(path: &str) -> String {
    let path = path.replace('\\', "/");
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub fn parent(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) => Some("/".into()),
        Some(i) => Some(trimmed[..i].to_owned()),
        None => None,
    }
}

pub fn permission_string(mode: u32) -> String {
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        _ => '-',
    };
    let mut out = String::from(kind);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        out.push(if bits & 4 != 0 { 'r' } else { '-' });
        out.push(if bits & 2 != 0 { 'w' } else { '-' });
        out.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    // setuid, setgid and sticky bits show in the execute position.
    let mut chars: Vec<char> = out.chars().collect();
    if mode & 0o4000 != 0 {
        chars[3] = if chars[3] == 'x' { 's' } else { 'S' };
    }
    if mode & 0o2000 != 0 {
        chars[6] = if chars[6] == 'x' { 's' } else { 'S' };
    }
    if mode & 0o1000 != 0 {
        chars[9] = if chars[9] == 'x' { 't' } else { 'T' };
    }
    chars.into_iter().collect()
}

fn kind_of(attrs: &FileAttributes) -> &'static str {
    match attrs.permissions.unwrap_or(0) & 0o170000 {
        0o040000 => "dir",
        0o120000 => "link",
        0o100000 => "file",
        0 => "file",
        _ => "other",
    }
}

/// Names for user and group ids, read once per session from /etc/passwd and /etc/group.
#[derive(Default, Clone)]
pub struct Names {
    pub users: HashMap<u32, String>,
    pub groups: HashMap<u32, String>,
}

pub async fn load_names(sftp: &SftpSession) -> Names {
    let parse = |text: String| -> HashMap<u32, String> {
        text.lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(':').collect();
                Some((fields.get(2)?.parse().ok()?, fields.first()?.to_string()))
            })
            .collect()
    };
    let users = sftp.read("/etc/passwd").await.map(|b| parse(String::from_utf8_lossy(&b).into_owned())).unwrap_or_default();
    let groups = sftp.read("/etc/group").await.map(|b| parse(String::from_utf8_lossy(&b).into_owned())).unwrap_or_default();
    Names { users, groups }
}

pub async fn resolve(sftp: &SftpSession, path: &str, home: &str) -> AppResult<String> {
    let path = path.trim();
    let wanted = if path.is_empty() || path == "~" {
        ".".to_owned()
    } else if let Some(rest) = path.strip_prefix("~/") {
        if home.is_empty() {
            rest.to_owned()
        } else {
            join(home, rest)
        }
    } else {
        path.to_owned()
    };
    Ok(normalize(&sftp.canonicalize(wanted).await?))
}

pub async fn list(sftp: &SftpSession, path: &str, home: &str, names: &Names) -> AppResult<Listing> {
    let resolved = resolve(sftp, path, home).await?;
    let read = sftp.read_dir(resolved.clone()).await?;
    let mut entries = Vec::new();
    for item in read {
        let name = item.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let attrs = item.metadata();
        let mode = attrs.permissions.unwrap_or(0);
        let path = join(&resolved, &name);
        entries.push(Entry {
            kind: kind_of(&attrs).into(),
            target_kind: None,
            size: attrs.size.unwrap_or(0),
            modified: attrs.mtime.map(u64::from),
            mode,
            permissions: permission_string(mode),
            owner: attrs.uid.map(|u| names.users.get(&u).cloned().unwrap_or_else(|| u.to_string())).unwrap_or_default(),
            group: attrs.gid.map(|g| names.groups.get(&g).cloned().unwrap_or_else(|| g.to_string())).unwrap_or_default(),
            name,
            path,
        });
    }
    // Links: find out whether they point to a folder, so they open like one.
    // Asked in groups: one by one, a folder full of links costs a round trip each.
    let links: Vec<usize> = (0..entries.len()).filter(|i| entries[*i].kind == "link").collect();
    for group in links.chunks(32) {
        let mut asked = Vec::new();
        for i in group {
            asked.push(sftp.metadata(entries[*i].path.clone()));
        }
        for (i, answer) in group.iter().zip(futures_util::future::join_all(asked).await) {
            let entry = &mut entries[*i];
            entry.target_kind = Some(match answer {
                Ok(target) => {
                    entry.size = target.size.unwrap_or(entry.size);
                    if kind_of(&target) == "dir" { "dir" } else { "file" }.into()
                }
                Err(_) => "broken".into(),
            });
        }
    }
    entries.sort_by(|a, b| {
        let a_dir = a.kind == "dir" || a.target_kind.as_deref() == Some("dir");
        let b_dir = b.kind == "dir" || b.target_kind.as_deref() == Some("dir");
        b_dir.cmp(&a_dir).then_with(|| natural_cmp(&a.name, &b.name))
    });
    Ok(Listing { parent: parent(&resolved), path: resolved, entries })
}

/// "file2" before "file10", case-insensitive.
pub fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (mut a, mut b) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (a.peek().copied(), b.peek().copied()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, _) => return std::cmp::Ordering::Less,
            (_, None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let mut na = String::new();
                while let Some(c) = a.peek().copied().filter(char::is_ascii_digit) {
                    na.push(c);
                    a.next();
                }
                let mut nb = String::new();
                while let Some(c) = b.peek().copied().filter(char::is_ascii_digit) {
                    nb.push(c);
                    b.next();
                }
                let ord = na.trim_start_matches('0').len().cmp(&nb.trim_start_matches('0').len()).then(na.trim_start_matches('0').cmp(nb.trim_start_matches('0')));
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (Some(x), Some(y)) => {
                let ord = x.to_lowercase().cmp(y.to_lowercase());
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
                a.next();
                b.next();
            }
        }
    }
}

pub fn looks_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8000)].contains(&0)
}

pub async fn read_text(sftp: &SftpSession, path: &str, max_bytes: u64) -> AppResult<TextFile> {
    let path = normalize(path);
    let attrs = sftp.metadata(path.clone()).await?;
    if kind_of(&attrs) == "dir" {
        return Err(AppError::msg("That is a folder"));
    }
    let size = attrs.size.unwrap_or(0);
    if size > max_bytes {
        return Err(AppError::msg(format!("This file is {} — larger than the {} the editor opens. Download it instead.", human_bytes(size), human_bytes(max_bytes))));
    }
    let bytes = sftp.read(path.clone()).await?;
    let (binary, content) = if looks_binary(&bytes) {
        (true, String::new())
    } else {
        match String::from_utf8(bytes) {
            Ok(text) => (false, text),
            // Not UTF-8 (latin1, say): editing would silently damage it.
            Err(_) => (true, String::new()),
        }
    };
    let writable = sftp.open_with_flags(path.clone(), OpenFlags::WRITE).await.map(|_| true).unwrap_or(false);
    Ok(TextFile { path, size, binary, content, modified: attrs.mtime.map(u64::from), writable })
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

async fn write_all(sftp: &SftpSession, path: &str, data: &[u8], flags: OpenFlags) -> AppResult<()> {
    let mut file = sftp.open_with_flags(path.to_owned(), flags).await?;
    file.write_all(data).await.map_err(|e| AppError::msg(e.to_string()))?;
    file.flush().await.map_err(|e| AppError::msg(e.to_string()))?;
    file.shutdown().await.map_err(|e| AppError::msg(e.to_string()))?;
    Ok(())
}

/// Saves text atomically. `expected_mtime` guards against overwriting a
/// change someone else made since the file was opened.
pub async fn write_text(ssh: &SshConnection, sftp: &SftpSession, path: &str, content: &str, expected_mtime: Option<u64>, force: bool) -> AppResult<Option<u64>> {
    let mut target = normalize(path);
    let existing = match sftp.metadata(target.clone()).await {
        Ok(attrs) => {
            // Follow a symlink so the link itself stays a link.
            if let Ok(real) = sftp.canonicalize(target.clone()).await {
                target = normalize(&real);
            }
            Some(attrs)
        }
        Err(_) => None,
    };
    if let (Some(attrs), Some(expected), false) = (&existing, expected_mtime, force) {
        if attrs.mtime.map(u64::from) != Some(expected) {
            return Err(AppError::msg("CONFLICT: The file was changed on the server after you opened it."));
        }
    }
    let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
    let temp =
        format!("{}/.{}.{}.tmp", parent(&target).unwrap_or_else(|| ".".into()), target.rsplit('/').next().unwrap_or("file"), &uuid::Uuid::new_v4().simple().to_string()[..8]);
    if write_all(sftp, &temp, content.as_bytes(), flags).await.is_err() {
        // The folder may be read-only while the file itself is writable.
        write_all(sftp, &target, content.as_bytes(), flags).await?;
        return Ok(sftp.metadata(target).await.ok().and_then(|a| a.mtime.map(u64::from)));
    }
    if let Some(attrs) = &existing {
        let mut keep = FileAttributes::empty();
        keep.permissions = attrs.permissions.map(|p| p & 0o7777);
        let _ = sftp.set_metadata(temp.clone(), keep).await;
        if attrs.uid.is_some() {
            let mut owner = FileAttributes::empty();
            owner.uid = attrs.uid;
            owner.gid = attrs.gid;
            let _ = sftp.set_metadata(temp.clone(), owner).await;
        }
    }
    // `mv` replaces atomically; plain SFTP rename refuses to overwrite.
    let moved = ssh.exec(&format!("mv -f -- {} {}", shell_quote(&temp), shell_quote(&target)), None, Duration::from_secs(30)).await.map(|o| o.ok()).unwrap_or(false);
    if !moved {
        let _ = sftp.remove_file(target.clone()).await;
        if let Err(error) = sftp.rename(temp.clone(), target.clone()).await {
            let _ = sftp.remove_file(temp).await;
            return Err(error.into());
        }
    }
    Ok(sftp.metadata(target).await.ok().and_then(|a| a.mtime.map(u64::from)))
}

/// The shell script that saves `content` to `path` with administrator rights.
/// It writes into the existing file, so its owner, group and permissions stay
/// the same, and refuses when the file changed since `expected_mtime`.
fn elevated_write_script(path: &str, content: &str, expected_mtime: Option<u64>, force: bool) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
    let mut body = String::with_capacity(encoded.len() + encoded.len() / 76 + 1);
    for chunk in encoded.as_bytes().chunks(76) {
        body.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        body.push('\n');
    }
    let check = match (expected_mtime, force) {
        (Some(m), false) => format!("[ ! -e \"$f\" ] || [ \"$(stat -c %Y -- \"$f\")\" = {m} ] || {{ echo CONFLICT; exit 0; }}\n"),
        _ => String::new(),
    };
    format!(
        "set -e\nf={path}\nf=$(readlink -f -- \"$f\" 2>/dev/null || printf '%s' \"$f\")\n{check}t=$(mktemp)\ntrap 'rm -f \"$t\"' EXIT\nbase64 -d > \"$t\" <<'VPS_STUDIO_EOF'\n{body}VPS_STUDIO_EOF\ncat \"$t\" > \"$f\"\necho \"SAVED $(stat -c %Y -- \"$f\")\"\n",
        path = shell_quote(&normalize(path))
    )
}

/// Saves a file the user cannot write, through root or sudo.
pub async fn write_text_elevated(remote: &dyn crate::system::Remote, privilege: &crate::system::Privilege, path: &str, content: &str, expected_mtime: Option<u64>, force: bool) -> AppResult<Option<u64>> {
    let script = elevated_write_script(path, content, expected_mtime, force);
    let output = crate::system::run_elevated(remote, privilege, &script, Duration::from_secs(120)).await?;
    let out = output.stdout.trim();
    if out.contains("CONFLICT") {
        return Err(AppError::msg("CONFLICT: The file was changed on the server after you opened it."));
    }
    match out.lines().last().and_then(|l| l.strip_prefix("SAVED ")) {
        Some(mtime) => Ok(mtime.trim().parse().ok()),
        None => Err(AppError::msg(format!("The file could not be saved: {}", output.stderr.trim().lines().last().unwrap_or("no answer from the server")))),
    }
}

pub async fn create_file(sftp: &SftpSession, path: &str) -> AppResult<()> {
    let path = normalize(path);
    if sftp.try_exists(path.clone()).await.unwrap_or(false) {
        return Err(AppError::msg("Something with that name already exists"));
    }
    write_all(sftp, &path, b"", OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE).await
}

pub async fn mkdir(sftp: &SftpSession, path: &str) -> AppResult<()> {
    Ok(sftp.create_dir(normalize(path)).await?)
}

pub async fn rename(sftp: &SftpSession, from: &str, to: &str) -> AppResult<()> {
    let to = normalize(to);
    if sftp.try_exists(to.clone()).await.unwrap_or(false) {
        return Err(AppError::msg("Something with that name already exists there"));
    }
    Ok(sftp.rename(normalize(from), to).await?)
}

fn protected(path: &str) -> bool {
    matches!(path, "/" | "." | "" | "/bin" | "/boot" | "/dev" | "/etc" | "/home" | "/lib" | "/lib64" | "/proc" | "/root" | "/sbin" | "/sys" | "/usr" | "/var")
}

/// Deletes a file or folder. A folder is removed by the server itself, which is
/// many times faster than one request per file; without a shell it goes one by
/// one over SFTP. A link is removed as a link, never followed.
pub async fn delete(ssh: &SshConnection, sftp: &SftpSession, path: &str) -> AppResult<()> {
    let path = normalize(path);
    let Some(command) = delete_command(&path) else { return delete_one_by_one(sftp, &path).await };
    if protected(&path) || kind_of(&sftp.symlink_metadata(path.clone()).await?) != "dir" {
        return delete_one_by_one(sftp, &path).await;
    }
    match ssh.exec(&command, None, Duration::from_secs(1800)).await {
        Ok(output) if output.ok() => Ok(()),
        Ok(output) if output.stderr.contains("rm:") => Err(AppError::msg(output.stderr.trim().lines().last().unwrap_or_default().trim_start_matches("rm: "))),
        Err(e @ AppError::Timeout(_)) => Err(e),
        _ => delete_one_by_one(sftp, &path).await,
    }
}

/// Only for full paths, so the command can never mean another place.
fn delete_command(path: &str) -> Option<String> {
    (path.starts_with('/') && !protected(path)).then(|| format!("rm -rf -- {}", shell_quote(path)))
}

fn delete_one_by_one<'a>(sftp: &'a SftpSession, path: &'a str) -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<()>> + Send + 'a>> {
    Box::pin(async move {
        let path = normalize(path);
        if protected(&path) {
            return Err(AppError::msg(format!("{path} is a system folder and cannot be deleted from here")));
        }
        let attrs = sftp.symlink_metadata(path.clone()).await?;
        if kind_of(&attrs) != "dir" {
            return Ok(sftp.remove_file(path).await?);
        }
        for item in sftp.read_dir(path.clone()).await? {
            let name = item.file_name();
            if name == "." || name == ".." {
                continue;
            }
            delete_one_by_one(sftp, &join(&path, &name)).await?;
        }
        Ok(sftp.remove_dir(path).await?)
    })
}

pub async fn chmod(sftp: &SftpSession, path: &str, mode: u32) -> AppResult<()> {
    if mode > 0o7777 {
        return Err(AppError::msg("Permissions must be an octal number like 644 or 755"));
    }
    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(mode);
    Ok(sftp.set_metadata(normalize(path), attrs).await?)
}

/// Server-side copy; much faster than downloading and uploading again.
pub async fn copy(ssh: &SshConnection, from: &str, to: &str) -> AppResult<()> {
    let output = ssh.exec(&format!("cp -a -- {} {}", shell_quote(&normalize(from)), shell_quote(&normalize(to))), None, Duration::from_secs(600)).await?;
    if output.ok() {
        Ok(())
    } else {
        Err(AppError::msg(format!("Copy failed: {}", output.stderr.trim())))
    }
}

/// What one measurement found: a folder with everything below it.
#[derive(Clone, Debug, Default)]
pub struct Sizes {
    pub root: String,
    /// Bytes on disk per folder. Small folders deep down are left out.
    pub folders: HashMap<String, u64>,
    /// Places on another kind of file system (/proc, network shares, memory).
    pub skipped: Vec<String>,
    /// Some folders could not be read, so the numbers are too low.
    pub incomplete: bool,
}

/// How much space a folder takes, as far as it was measured.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FolderSize {
    Bytes(u64),
    /// Measured, but too small to be listed one by one.
    Small,
}

fn inside(path: &str, folder: &str) -> bool {
    path == folder || folder == "/" || path.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'))
}

/// Everything measured in this session, so browsing on needs no new wait.
#[derive(Default)]
pub struct SizeCache {
    folders: HashMap<String, u64>,
    roots: Vec<String>,
    skipped: Vec<String>,
}

impl SizeCache {
    pub fn add(&mut self, sizes: Sizes) {
        let root = sizes.root;
        self.folders.retain(|path, _| !inside(path, &root));
        self.skipped.retain(|path| !inside(path, &root));
        self.roots.retain(|path| !inside(path, &root));
        self.folders.extend(sizes.folders);
        self.skipped.extend(sizes.skipped);
        self.roots.push(root);
    }

    pub fn get(&self, path: &str) -> Option<FolderSize> {
        if let Some(bytes) = self.folders.get(path) {
            return Some(FolderSize::Bytes(*bytes));
        }
        let measured = self.roots.iter().any(|r| inside(path, r)) && !self.skipped.iter().any(|s| inside(path, s));
        measured.then_some(FolderSize::Small)
    }

    /// Something was deleted: take its size off every folder above it.
    pub fn removed(&mut self, path: &str, file_size: u64) {
        let size = self.folders.get(path).copied().unwrap_or(file_size);
        self.folders.retain(|p, _| !inside(p, path));
        for (folder, bytes) in self.folders.iter_mut() {
            if inside(path, folder) {
                *bytes = bytes.saturating_sub(size);
            }
        }
    }
}

/// Folders under this size are only listed near the top, which keeps the answer
/// for a whole disk small.
const SMALL_KB: u64 = 1024;

/// Reads a folder and everything in it with one `du`, at low priority. Other
/// disks mounted inside are measured too; /proc (which claims to be terabytes),
/// network shares and memory file systems are not.
fn sizes_script(root: &str) -> String {
    let levels = root.split('/').filter(|p| !p.is_empty()).count() + 2;
    format!(
        r#"D={root}
LC_ALL=C; export LC_ALL
[ "$D" = / ] && P=/ || P="$D/"
case "$(stat -f -c %T -- "$D" 2>/dev/null)" in proc|sysfs|devtmpfs|cgroup*|debugfs|tracefs|securityfs) echo VIRTUAL; exit 0 ;; esac
low=nice
command -v ionice >/dev/null 2>&1 && ionice -c3 true 2>/dev/null && low="nice ionice -c3"
measure() {{
  $low du -kx -- "$1" | awk '{{ i = index($0, "\t"); p = substr($0, i + 1); q = p; n = gsub("/", "/", q); if ($1 + 0 >= {SMALL_KB} || n <= {levels}) print "D " $1 " " p }}'
}}
echo "R $D"
measure "$D"
while read -r _ m type _; do
  case "$m" in *\\*) m=$(printf '%b' "$(printf '%s' "$m" | sed 's/\\\([0-7][0-7][0-7]\)/\\0\1/g')") ;; esac
  case "$m" in "$P"?*) ;; *) continue ;; esac
  case "$type" in
    ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs|vfat|exfat|ntfs|ntfs3|fuseblk)
      [ "$(stat -c %d -- "$m")" = "$(stat -c %d -- "$m/..")" ] && continue
      echo "R $m"
      measure "$m" ;;
    *) echo "S $m" ;;
  esac
done < /proc/mounts
"#,
        root = shell_quote(root)
    )
}

fn parse_sizes(root: &str, output: &str) -> Sizes {
    let mut sizes = Sizes { root: root.to_owned(), ..Default::default() };
    let mut disks: Vec<String> = Vec::new();
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("D ") {
            if let Some((kb, path)) = rest.split_once(' ') {
                if let Ok(kb) = kb.parse::<u64>() {
                    sizes.folders.insert(path.to_owned(), kb * 1024);
                }
            }
        } else if let Some(path) = line.strip_prefix("S ") {
            sizes.skipped.push(path.to_owned());
        } else if let Some(path) = line.strip_prefix("R ").filter(|p| *p != root) {
            disks.push(path.to_owned());
        }
    }
    // `du` stays on one disk, so a disk mounted further down is not yet part of
    // the folders above it. Every disk adds what was measured on itself.
    let disks: Vec<(String, u64)> = disks
        .into_iter()
        .map(|disk| {
            let size = sizes.folders.get(&disk).copied().unwrap_or(0);
            (disk, size)
        })
        .collect();
    for (disk, size) in disks {
        let mut above = parent(&disk);
        while let Some(folder) = above.filter(|f| inside(f, root)) {
            *sizes.folders.entry(folder.clone()).or_insert(0) += size;
            above = parent(&folder);
        }
    }
    sizes
}

/// Measures `root` and every folder in it; "/" measures the whole server.
pub async fn sizes(remote: &dyn crate::system::Remote, privilege: &crate::system::Privilege, root: &str) -> AppResult<Sizes> {
    let root = normalize(root);
    let (output, _) = crate::system::run_best(remote, privilege, &sizes_script(&root), Duration::from_secs(30 * 60)).await?;
    if output.stdout.trim() == "VIRTUAL" {
        return Err(AppError::msg("This folder is made up by Linux itself and takes no space on the disk"));
    }
    let mut sizes = parse_sizes(&root, &output.stdout);
    if !sizes.folders.contains_key(&root) {
        return Err(AppError::msg(format!("The folder could not be measured: {}", output.stderr.lines().next().unwrap_or("no answer from the server"))));
    }
    sizes.incomplete = output.stderr.contains("Permission denied");
    Ok(sizes)
}

/// Finds files by name below a folder.
pub async fn search(ssh: &SshConnection, root: &str, query: &str) -> AppResult<Vec<String>> {
    let query = query.trim();
    if query.is_empty() {
        return Ok(vec![]);
    }
    let pattern = format!("*{}*", query.replace(['*', '?', '[', ']'], ""));
    let output = ssh
        .exec(&format!("find {} -xdev -maxdepth 8 -iname {} 2>/dev/null | head -n 500", shell_quote(&normalize(root)), shell_quote(&pattern)), None, Duration::from_secs(60))
        .await?;
    Ok(output.stdout.lines().map(str::to_owned).collect())
}

// ------------------------------------------------------------ transfers

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TransferUpdate {
    pub id: String,
    pub session_id: String,
    /// upload or download
    pub direction: String,
    pub name: String,
    pub done: u64,
    pub total: u64,
    /// running, done, failed, cancelled
    pub state: String,
    pub error: Option<String>,
    pub bytes_per_second: f64,
    pub destination: String,
}

pub struct Transfer {
    pub cancel: AtomicBool,
    pub done: AtomicU64,
    /// Bytes to copy in total; for a folder only known once it has been read.
    pub total: AtomicU64,
}

/// Collects the files under a local path (a file, or a folder recursively).
pub fn local_files(root: &Path) -> std::io::Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    let base = root.parent().unwrap_or(root).to_owned();
    let mut stack = vec![root.to_owned()];
    while let Some(path) = stack.pop() {
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                stack.push(entry?.path());
            }
        } else if meta.is_file() {
            let relative = path.strip_prefix(&base).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            out.push((path, relative));
        }
    }
    Ok(out)
}

/// A free name like "report (2).pdf" when "report.pdf" exists.
pub async fn free_remote_name(sftp: &SftpSession, path: &str) -> String {
    if !sftp.try_exists(path.to_owned()).await.unwrap_or(false) {
        return path.to_owned();
    }
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 2..1000 {
        let candidate = format!("{dir}/{stem} ({n}){ext}");
        if !sftp.try_exists(candidate.clone()).await.unwrap_or(true) {
            return candidate;
        }
    }
    path.to_owned()
}

pub fn free_local_name(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_owned();
    }
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = path.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for n in 2..1000 {
        let candidate = path.with_file_name(format!("{stem} ({n}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_owned()
}

const CHUNK: usize = 255 * 1024;

pub async fn ensure_remote_dirs(sftp: &SftpSession, dir: &str) {
    let mut current = String::new();
    for part in dir.split('/').filter(|p| !p.is_empty()) {
        current = format!("{current}/{part}");
        if !sftp.try_exists(current.clone()).await.unwrap_or(false) {
            let _ = sftp.create_dir(current.clone()).await;
        }
    }
}

/// Copies one local file to the server, reporting progress.
pub async fn upload_file(sftp: &SftpSession, local: &Path, remote: &str, transfer: &Transfer, mut progress: impl FnMut(u64)) -> AppResult<()> {
    let mut input = tokio::fs::File::open(local).await?;
    let mut output = sftp.open_with_flags(remote.to_owned(), OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE).await?;
    let mut buffer = vec![0u8; CHUNK];
    let mut last = Instant::now();
    loop {
        if transfer.cancel.load(Ordering::Relaxed) {
            drop(output);
            let _ = sftp.remove_file(remote.to_owned()).await;
            return Err(AppError::Cancelled);
        }
        let read = input.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read]).await.map_err(|e| AppError::msg(e.to_string()))?;
        transfer.done.fetch_add(read as u64, Ordering::Relaxed);
        if last.elapsed() > Duration::from_millis(120) {
            progress(transfer.done.load(Ordering::Relaxed));
            last = Instant::now();
        }
    }
    output.shutdown().await.map_err(|e| AppError::msg(e.to_string()))?;
    progress(transfer.done.load(Ordering::Relaxed));
    Ok(())
}

/// Copies one remote file to the local disk, reporting progress. Written to a
/// ".part" file first, so an interrupted download never looks complete.
pub async fn download_file(sftp: &SftpSession, remote: &str, local: &Path, transfer: &Transfer, mut progress: impl FnMut(u64)) -> AppResult<()> {
    let mut input = sftp.open(remote.to_owned()).await?;
    let partial = local.with_extension(format!("{}part", local.extension().map(|e| format!("{}.", e.to_string_lossy())).unwrap_or_default()));
    if let Some(dir) = local.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let mut output = tokio::fs::File::create(&partial).await?;
    let mut buffer = vec![0u8; CHUNK];
    let mut last = Instant::now();
    let result: AppResult<()> = async {
        loop {
            if transfer.cancel.load(Ordering::Relaxed) {
                return Err(AppError::Cancelled);
            }
            let read = input.read(&mut buffer).await.map_err(|e| AppError::msg(e.to_string()))?;
            if read == 0 {
                break;
            }
            output.write_all(&buffer[..read]).await?;
            transfer.done.fetch_add(read as u64, Ordering::Relaxed);
            if last.elapsed() > Duration::from_millis(120) {
                progress(transfer.done.load(Ordering::Relaxed));
                last = Instant::now();
            }
        }
        output.flush().await?;
        Ok(())
    }
    .await;
    drop(output);
    match result {
        Ok(()) => {
            tokio::fs::rename(&partial, local).await?;
            progress(transfer.done.load(Ordering::Relaxed));
            Ok(())
        }
        Err(error) => {
            let _ = tokio::fs::remove_file(&partial).await;
            Err(error)
        }
    }
}

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Lists every file below a remote path with its size, for folder downloads.
pub fn remote_files<'a>(sftp: &'a SftpSession, root: &'a str, base: &'a str) -> BoxFuture<'a, AppResult<Vec<(String, String, u64)>>> {
    Box::pin(async move {
        let attrs = sftp.metadata(root.to_owned()).await?;
        let relative = root.strip_prefix(base).unwrap_or(root).trim_start_matches('/').to_owned();
        if kind_of(&attrs) != "dir" {
            return Ok(vec![(root.to_owned(), relative, attrs.size.unwrap_or(0))]);
        }
        let mut out = Vec::new();
        for item in sftp.read_dir(root.to_owned()).await? {
            let name = item.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let child = join(root, &name);
            let meta = item.metadata();
            match kind_of(&meta) {
                "dir" => out.extend(remote_files(sftp, &child, base).await?),
                "file" => out.push((child.clone(), child.strip_prefix(base).unwrap_or(&child).trim_start_matches('/').to_owned(), meta.size.unwrap_or(0))),
                _ => {}
            }
        }
        Ok(out)
    })
}

pub fn new_transfer(total: u64) -> Arc<Transfer> {
    Arc::new(Transfer { cancel: AtomicBool::new(false), done: AtomicU64::new(0), total: AtomicU64::new(total) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevated_save_script_round_trips_and_checks_the_date() {
        let text = "server {\n  listen 80; # 'quotes' and $vars and VPS_STUDIO_EOF\n}\n";
        let script = elevated_write_script("/etc/nginx/it's.conf", text, Some(1700000000), false);
        assert!(script.contains("f='/etc/nginx/it'\\''s.conf'"), "{script}");
        assert!(script.contains("= 1700000000 ] || { echo CONFLICT"));
        assert!(!script.contains("$vars"), "content is encoded, never run");
        assert!(!elevated_write_script("/a", text, Some(1), true).contains("CONFLICT"));
    }

    #[test]
    fn paths() {
        assert_eq!(normalize("/var//www/../log/"), "/var/log");
        assert_eq!(normalize("/.."), "/");
        assert_eq!(normalize("a\\b"), "a/b");
        assert_eq!(parent("/var/log"), Some("/var".into()));
        assert_eq!(parent("/var"), Some("/".into()));
        assert_eq!(parent("/"), None);
        assert_eq!(join("/", "etc"), "/etc");
        assert_eq!(join("/etc", "hosts"), "/etc/hosts");
    }

    #[test]
    fn permission_strings() {
        assert_eq!(permission_string(0o100644), "-rw-r--r--");
        assert_eq!(permission_string(0o040755), "drwxr-xr-x");
        assert_eq!(permission_string(0o104755), "-rwsr-xr-x");
        assert_eq!(permission_string(0o041777), "drwxrwxrwt");
        assert_eq!(permission_string(0o120777), "lrwxrwxrwx");
    }

    #[test]
    fn natural_sorting() {
        let mut names = vec!["file10", "File2", "file1", "a", "file02b"];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(names, vec!["a", "file1", "File2", "file02b", "file10"]);
    }

    #[test]
    fn protected_folders_cannot_be_deleted() {
        assert!(protected("/"));
        assert!(protected("/etc"));
        assert!(!protected("/etc/nginx"));
        assert!(!protected("/home/me/tmp"));
        assert_eq!(delete_command("/"), None);
        assert_eq!(delete_command("/etc"), None);
        assert_eq!(delete_command("tmp"), None, "only full paths");
        assert_eq!(delete_command("/srv/it's; rm x").unwrap(), r"rm -rf -- '/srv/it'\''s; rm x'");
    }

    #[test]
    fn folder_sizes_add_up_across_disks() {
        let out = "R /\nD 500 /var\nD 9000 /srv\nD 20000 /\nR /srv/data\nD 70000 /srv/data/my films\nD 80000 /srv/data\nR /srv/data/old\nD 1000 /srv/data/old\nS /proc\nS /run\n";
        let sizes = parse_sizes("/", out);
        let kb = |p: &str| sizes.folders[p] / 1024;
        assert_eq!(kb("/srv/data/my films"), 70000);
        assert_eq!(kb("/srv/data"), 81000);
        assert_eq!(kb("/srv"), 90000);
        assert_eq!(kb("/"), 101000);
        assert_eq!(kb("/var"), 500);

        let mut cache = SizeCache::default();
        assert_eq!(cache.get("/var"), None);
        cache.add(sizes);
        assert_eq!(cache.get("/var"), Some(FolderSize::Bytes(500 * 1024)));
        assert_eq!(cache.get("/var/tiny/deep"), Some(FolderSize::Small));
        assert_eq!(cache.get("/proc/1"), None);
        assert_eq!(cache.get("/running"), Some(FolderSize::Small), "/run is skipped, /running is not");

        cache.removed("/srv/data/my films", 0);
        assert_eq!(cache.get("/srv/data"), Some(FolderSize::Bytes(11000 * 1024)));
        assert_eq!(cache.get("/"), Some(FolderSize::Bytes(31000 * 1024)));
        assert_eq!(cache.get("/var"), Some(FolderSize::Bytes(500 * 1024)));

        // Measuring one folder again only replaces that part.
        cache.add(parse_sizes("/srv", "R /srv\nD 5 /srv\n"));
        assert_eq!(cache.get("/srv"), Some(FolderSize::Bytes(5 * 1024)));
        assert_eq!(cache.get("/srv/data"), Some(FolderSize::Small));
        assert_eq!(cache.get("/var"), Some(FolderSize::Bytes(500 * 1024)));
    }

    #[tokio::test]
    async fn virtual_and_unreadable_folders_say_so() {
        use crate::system::{fake::FakeRemote, Privilege};
        let none = Privilege::default();
        let error = sizes(&FakeRemote::new().answer("du -kx", "VIRTUAL\n"), &none, "/proc").await.unwrap_err();
        assert!(error.to_string().contains("takes no space"));
        let denied = crate::ssh::ExecOutput { stdout: "R /a\nD 4 /a\n".into(), stderr: "du: cannot read directory '/a/b': Permission denied\n".into(), code: Some(0) };
        assert!(sizes(&FakeRemote::new().answer_full("du -kx", denied), &none, "/a/").await.unwrap().incomplete);
        assert!(sizes(&FakeRemote::new(), &none, "/gone").await.is_err());
        assert!(sizes_script("/srv/it's").starts_with(r"D='/srv/it'\''s'"));
    }

    #[test]
    fn local_names_and_sizes() {
        let dir = std::env::temp_dir().join(format!("files-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), "1").unwrap();
        std::fs::write(dir.join("sub").join("b.txt"), "2").unwrap();
        let mut found: Vec<String> = local_files(&dir).unwrap().into_iter().map(|(_, r)| r).collect();
        found.sort();
        let base = dir.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(found, vec![format!("{base}/a.txt"), format!("{base}/sub/b.txt")]);
        assert_eq!(free_local_name(&dir.join("a.txt")).file_name().unwrap(), "a (2).txt");
        assert_eq!(free_local_name(&dir.join("new.txt")).file_name().unwrap(), "new.txt");
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert!(looks_binary(b"ab\0c"));
    }
}
