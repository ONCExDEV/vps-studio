//! Saved servers, settings and the local audit log. Plain JSON files in the
//! data folder; secrets never appear here, they live in the vault.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};
use crate::paths;

const CONNECTIONS_FILE: &str = "connections.json";
const SETTINGS_FILE: &str = "settings.json";
const AUDIT_FILE: &str = "audit.log";
const AUDIT_MAX_BYTES: u64 = 512 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    #[default]
    Password,
    Key,
    Agent,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Connection {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: AuthMethod,
    pub key_path: String,
    /// Another saved connection to hop through (like OpenSSH's ProxyJump).
    pub jump_id: Option<String>,
    pub start_path: String,
    pub color: String,
    pub group: String,
    pub notes: String,
    pub favorite: bool,
    pub created_at: u64,
    pub last_used_at: Option<u64>,
    /// Filled in when sent to the UI; never written to disk.
    #[serde(skip_deserializing)]
    pub has_password: bool,
    #[serde(skip_deserializing)]
    pub has_passphrase: bool,
}

/// What the UI sends when saving. Secrets: absent = keep, empty = remove.
#[derive(Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionInput {
    #[serde(flatten)]
    pub connection: Connection,
    pub password: Option<String>,
    pub passphrase: Option<String>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> AppResult<T> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(T::default()),
        Ok(text) => serde_json::from_str(&text).map_err(|error| {
            // Keep the damaged file instead of overwriting it with an empty list on the next save.
            let backup = path.with_extension(format!("damaged-{}", now_ms()));
            let _ = std::fs::copy(path, &backup);
            AppError::msg(format!("{} is damaged ({error}). A copy was kept as {}.", path.display(), backup.display()))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(error.into()),
    }
}

pub fn secret_name(connection_id: &str, kind: &str) -> String {
    format!("conn:{connection_id}:{kind}")
}

pub fn list_connections() -> AppResult<Vec<Connection>> {
    read_json(&paths::file(CONNECTIONS_FILE))
}

fn write_connections(list: &[Connection]) -> AppResult<()> {
    paths::write_atomic(&paths::file(CONNECTIONS_FILE), serde_json::to_string_pretty(list)?.as_bytes())?;
    Ok(())
}

pub fn get_connection(id: &str) -> AppResult<Connection> {
    list_connections()?.into_iter().find(|c| c.id == id).ok_or_else(|| AppError::NotFound("That server is no longer saved".into()))
}

pub fn validate(connection: &Connection) -> AppResult<()> {
    let host = connection.host.trim();
    if host.is_empty() {
        return Err(AppError::msg("Enter a host name or IP address"));
    }
    if host.contains(char::is_whitespace) || host.starts_with('-') {
        return Err(AppError::msg("The host name contains characters that are not allowed"));
    }
    if connection.username.trim().is_empty() {
        return Err(AppError::msg("Enter a user name"));
    }
    if connection.port == 0 {
        return Err(AppError::msg("The port must be between 1 and 65535"));
    }
    Ok(())
}

/// Inserts or updates a connection and returns the stored version.
pub fn save_connection(mut connection: Connection) -> AppResult<Connection> {
    connection.host = connection.host.trim().to_owned();
    connection.username = connection.username.trim().to_owned();
    connection.name = connection.name.trim().to_owned();
    if connection.port == 0 {
        connection.port = 22;
    }
    if connection.name.is_empty() {
        connection.name = connection.host.clone();
    }
    if connection.start_path.trim().is_empty() {
        connection.start_path = "~".into();
    }
    validate(&connection)?;

    let mut list = list_connections()?;
    if connection.jump_id.as_deref() == Some(connection.id.as_str()) {
        connection.jump_id = None;
    }
    match list.iter_mut().find(|c| !connection.id.is_empty() && c.id == connection.id) {
        Some(existing) => {
            connection.created_at = existing.created_at;
            connection.last_used_at = existing.last_used_at;
            *existing = connection.clone();
        }
        None => {
            connection.id = uuid::Uuid::new_v4().to_string();
            connection.created_at = now_ms();
            list.push(connection.clone());
        }
    }
    write_connections(&list)?;
    Ok(connection)
}

pub fn delete_connection(id: &str) -> AppResult<()> {
    let mut list = list_connections()?;
    list.retain(|c| c.id != id);
    for other in list.iter_mut() {
        if other.jump_id.as_deref() == Some(id) {
            other.jump_id = None;
        }
    }
    write_connections(&list)
}

pub fn touch_connection(id: &str) -> AppResult<()> {
    let mut list = list_connections()?;
    if let Some(found) = list.iter_mut().find(|c| c.id == id) {
        found.last_used_at = Some(now_ms());
        write_connections(&list)?;
    }
    Ok(())
}

/// Replaces the whole list order (drag and drop in the server list).
pub fn reorder_connections(ids: &[String]) -> AppResult<()> {
    let mut list = list_connections()?;
    let position: HashMap<&str, usize> = ids.iter().enumerate().map(|(i, id)| (id.as_str(), i)).collect();
    list.sort_by_key(|c| position.get(c.id.as_str()).copied().unwrap_or(usize::MAX));
    write_connections(&list)
}

// ------------------------------------------------------------------ settings

/// Settings are owned by the UI; the backend only stores them.
pub fn load_settings() -> AppResult<serde_json::Value> {
    let value: serde_json::Value = read_json(&paths::file(SETTINGS_FILE))?;
    Ok(if value.is_null() { serde_json::json!({}) } else { value })
}

pub fn save_settings(value: &serde_json::Value) -> AppResult<()> {
    if !value.is_object() {
        return Err(AppError::msg("Settings must be an object"));
    }
    paths::write_atomic(&paths::file(SETTINGS_FILE), serde_json::to_string_pretty(value)?.as_bytes())?;
    Ok(())
}

// --------------------------------------------------------------------- audit

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub time: u64,
    pub server: String,
    pub action: String,
    pub target: String,
    pub ok: bool,
    #[serde(default)]
    pub detail: String,
}

/// Appends one line to the audit log. Never fails the action it records.
pub fn audit(server: &str, action: &str, target: &str, ok: bool, detail: &str) {
    let entry = AuditEntry { time: now_ms(), server: server.to_owned(), action: action.to_owned(), target: target.to_owned(), ok, detail: detail.chars().take(300).collect() };
    let path = paths::file(AUDIT_FILE);
    if std::fs::metadata(&path).map(|m| m.len() > AUDIT_MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    if let Ok(line) = serde_json::to_string(&entry) {
        use std::io::Write;
        let _ = std::fs::create_dir_all(paths::data_dir());
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(file, "{line}");
        }
    }
}

pub fn read_audit(limit: usize) -> Vec<AuditEntry> {
    let text = std::fs::read_to_string(paths::file(AUDIT_FILE)).unwrap_or_default();
    let mut entries: Vec<AuditEntry> = text.lines().filter_map(|line| serde_json::from_str(line).ok()).collect();
    entries.reverse();
    entries.truncate(limit);
    entries
}

pub fn clear_audit() -> AppResult<()> {
    let _ = std::fs::remove_file(paths::file(AUDIT_FILE));
    let _ = std::fs::remove_file(paths::file(AUDIT_FILE).with_extension("log.1"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempData;

    fn sample(host: &str) -> Connection {
        Connection { host: host.into(), username: "root".into(), ..Default::default() }
    }

    #[test]
    fn saves_updates_and_deletes() {
        let _data = TempData::new();
        let saved = save_connection(sample("10.0.0.1")).unwrap();
        assert!(!saved.id.is_empty());
        assert_eq!((saved.port, saved.name.as_str(), saved.start_path.as_str()), (22, "10.0.0.1", "~"));

        let mut changed = saved.clone();
        changed.name = "Web".into();
        save_connection(changed).unwrap();
        let list = list_connections().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Web");
        assert_eq!(list[0].created_at, saved.created_at);

        let second = save_connection(Connection { jump_id: Some(saved.id.clone()), ..sample("db") }).unwrap();
        delete_connection(&saved.id).unwrap();
        let list = list_connections().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, second.id);
        assert_eq!(list[0].jump_id, None, "a jump host that was removed is unlinked");
    }

    #[test]
    fn rejects_bad_input() {
        let _data = TempData::new();
        assert!(save_connection(sample("")).is_err());
        assert!(save_connection(sample("-oProxyCommand=evil")).is_err());
        assert!(save_connection(Connection { username: " ".into(), ..sample("h") }).is_err());
    }

    #[test]
    fn damaged_file_is_kept_not_overwritten() {
        let data = TempData::new();
        std::fs::write(paths::file(CONNECTIONS_FILE), "{not json").unwrap();
        assert!(list_connections().is_err());
        let backups = std::fs::read_dir(&data.dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("damaged"));
        assert_eq!(backups.count(), 1);
    }

    #[test]
    fn audit_log_round_trip() {
        let _data = TempData::new();
        audit("web", "service.restart", "nginx", true, "");
        audit("web", "file.delete", "/tmp/x", false, "Permission denied");
        let entries = read_audit(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "file.delete", "newest first");
        clear_audit().unwrap();
        assert!(read_audit(10).is_empty());
    }

    #[test]
    fn settings_round_trip() {
        let _data = TempData::new();
        assert_eq!(load_settings().unwrap(), serde_json::json!({}));
        save_settings(&serde_json::json!({"theme": "midnight"})).unwrap();
        assert_eq!(load_settings().unwrap()["theme"], "midnight");
        assert!(save_settings(&serde_json::json!([1])).is_err());
    }
}
