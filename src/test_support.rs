//! Helpers for unit tests: a throwaway data folder and no keychain access.

use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Points the app at a fresh temporary data folder for as long as it lives.
/// Tests that use it run one at a time, because the folder is process-wide.
pub struct TempData {
    pub dir: std::path::PathBuf,
    _guard: MutexGuard<'static, ()>,
}

impl TempData {
    pub fn new() -> Self {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("app-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("APP_DATA_DIR", &dir);
        std::env::set_var("APP_KEYCHAIN", "off");
        TempData { dir, _guard: guard }
    }
}

impl Drop for TempData {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        std::env::remove_var("APP_DATA_DIR");
    }
}
