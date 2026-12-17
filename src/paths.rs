//! Where the app keeps its files. Everything lives in one folder per user;
//! `APP_DATA_DIR` overrides it (used by tests so they never touch real data).

use std::path::{Path, PathBuf};

use crate::brand;

pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("APP_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    dirs::data_dir().or_else(dirs::home_dir).unwrap_or_else(std::env::temp_dir).join(brand::DATA_FOLDER)
}

pub fn file(name: &str) -> PathBuf {
    data_dir().join(name)
}

/// Writes through a temporary file and a rename, so a crash halfway never
/// leaves a half-written file behind. Files are private to the user.
pub fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&temp)?;
        handle.write_all(contents)?;
        handle.sync_all()?;
    }
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

/// Expands a leading `~` to the home folder.
pub fn expand_home(path: &str) -> PathBuf {
    let trimmed = path.trim();
    if let Some(rest) = trimmed.strip_prefix("~") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest.trim_start_matches(['/', '\\']));
        }
    }
    PathBuf::from(trimmed)
}

pub fn ssh_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|home| home.join(".ssh"))
}
