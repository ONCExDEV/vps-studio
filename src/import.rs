//! Bringing servers in from elsewhere: the user's OpenSSH config, and the
//! data of the older Electron version of this app (`~/.vps-studio`).

use std::collections::HashMap;

use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::paths;
use crate::store::{AuthMethod, Connection};

#[derive(Serialize, Clone, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigHost {
    pub alias: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub identity_file: String,
    pub proxy_jump: String,
}

/// Parses the parts of `ssh_config(5)` that matter for a server list.
/// `Match` blocks are skipped; `Host *` values act as defaults.
pub fn parse_ssh_config(text: &str) -> Vec<SshConfigHost> {
    let mut blocks: Vec<(Vec<String>, HashMap<String, String>)> = Vec::new();
    let mut current: Option<(Vec<String>, HashMap<String, String>)> = None;
    let mut skipping = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k.trim().to_lowercase(), v.trim().trim_start_matches('=').trim().trim_matches('"').to_owned()),
            None => continue,
        };
        match key.as_str() {
            "host" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                skipping = false;
                current = Some((value.split_whitespace().map(str::to_owned).collect(), HashMap::new()));
            }
            "match" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                skipping = true;
            }
            _ if skipping => {}
            _ => {
                let target = current.get_or_insert_with(|| (vec!["*".into()], HashMap::new()));
                // First value wins, as in OpenSSH.
                target.1.entry(key).or_insert(value);
            }
        }
    }
    if let Some(block) = current.take() {
        blocks.push(block);
    }

    let defaults: HashMap<String, String> = blocks.iter().filter(|(patterns, _)| patterns.iter().any(|p| p == "*")).flat_map(|(_, values)| values.clone()).collect();

    let mut hosts = Vec::new();
    for (patterns, values) in &blocks {
        for alias in patterns {
            if alias.contains(['*', '?', '!']) {
                continue;
            }
            let get = |key: &str| values.get(key).or_else(|| defaults.get(key)).cloned().unwrap_or_default();
            let host = get("hostname");
            hosts.push(SshConfigHost {
                alias: alias.clone(),
                host: if host.is_empty() { alias.clone() } else { host.replace("%h", alias) },
                port: get("port").parse().unwrap_or(22),
                user: get("user"),
                identity_file: get("identityfile"),
                proxy_jump: get("proxyjump").split(',').next().unwrap_or_default().trim().to_owned(),
            });
        }
    }
    hosts
}

pub fn read_ssh_config() -> Vec<SshConfigHost> {
    paths::ssh_dir().and_then(|dir| std::fs::read_to_string(dir.join("config")).ok()).map(|text| parse_ssh_config(&text)).unwrap_or_default()
}

pub fn to_connection(entry: &SshConfigHost, default_user: &str) -> Connection {
    Connection {
        name: entry.alias.clone(),
        host: entry.host.clone(),
        port: entry.port,
        username: if entry.user.is_empty() { default_user.to_owned() } else { entry.user.clone() },
        auth: if entry.identity_file.is_empty() { AuthMethod::Agent } else { AuthMethod::Key },
        key_path: entry.identity_file.clone(),
        start_path: "~".into(),
        group: "Imported".into(),
        ..Default::default()
    }
}

// ------------------------------------------------- previous app version data

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LegacyServer {
    pub connection: Connection,
    #[serde(skip)]
    pub password: Option<String>,
    #[serde(skip)]
    pub passphrase: Option<String>,
    pub has_secret: bool,
}

pub fn legacy_dir() -> Option<std::path::PathBuf> {
    let dir = dirs::home_dir()?.join(".vps-studio");
    dir.join("connections.json").exists().then_some(dir)
}

/// Decrypts the `v1:iv:tag:data` (AES-256-GCM) format of the old app.
fn legacy_decrypt(key: &[u8], blob: &str) -> Option<String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let parts: Vec<&str> = blob.split(':').collect();
    if parts.len() != 4 || parts[0] != "v1" || key.len() != 32 {
        return None;
    }
    let iv = B64.decode(parts[1]).ok()?;
    let tag = B64.decode(parts[2]).ok()?;
    let mut data = B64.decode(parts[3]).ok()?;
    if iv.len() != 12 {
        return None;
    }
    data.extend_from_slice(&tag);
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
    let plain = cipher.decrypt(aes_gcm::Nonce::from_slice(&iv), Payload { msg: &data, aad: &[] }).ok()?;
    String::from_utf8(plain).ok()
}

pub fn read_legacy(dir: &std::path::Path) -> AppResult<Vec<LegacyServer>> {
    let text = std::fs::read_to_string(dir.join("connections.json"))?;
    let list: Vec<serde_json::Value> = serde_json::from_str(&text).map_err(|e| AppError::msg(format!("Old data could not be read: {e}")))?;
    let key = std::fs::read(dir.join("secret.key")).unwrap_or_default();
    let mut out = Vec::new();
    for item in list {
        let text = |k: &str| item.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_owned();
        let secret = |k: &str| item.get(k).and_then(|v| v.as_str()).and_then(|b| legacy_decrypt(&key, b)).filter(|s| !s.is_empty());
        let password = secret("password");
        let passphrase = secret("passphrase");
        let auth = if text("authType") == "key" { AuthMethod::Key } else { AuthMethod::Password };
        let start = text("startPath");
        out.push(LegacyServer {
            connection: Connection {
                name: text("name"),
                host: text("host"),
                port: item.get("port").and_then(|v| v.as_u64()).unwrap_or(22) as u16,
                username: text("username"),
                auth,
                key_path: text("privateKeyPath"),
                start_path: if start.is_empty() || start == "." { "~".into() } else { start },
                color: text("color"),
                group: String::new(),
                ..Default::default()
            },
            has_secret: password.is_some() || passphrase.is_some(),
            password,
            passphrase,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_defaults_and_skips_patterns() {
        let config = r#"
# comment
Host *
    User admin
    ServerAliveInterval 30

Host web prod-web
    HostName 203.0.113.5
    Port 2222
    IdentityFile ~/.ssh/web_ed25519

Host db
    HostName=db.internal
    User=postgres
    ProxyJump web,other

Host *.example.com !skip
    User nobody

Match host foo
    User ignored
"#;
        let hosts = parse_ssh_config(config);
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].alias, "web");
        assert_eq!(hosts[0].host, "203.0.113.5");
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(hosts[0].user, "admin", "falls back to Host * value");
        assert_eq!(hosts[1].alias, "prod-web");
        assert_eq!(hosts[2].user, "postgres");
        assert_eq!(hosts[2].host, "db.internal");
        assert_eq!(hosts[2].proxy_jump, "web");
        let conn = to_connection(&hosts[2], "me");
        assert_eq!(conn.auth, AuthMethod::Agent);
    }

    #[test]
    fn decrypts_the_old_app_format() {
        use aes_gcm::aead::{Aead, KeyInit};
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let key = [7u8; 32];
        let iv = [9u8; 12];
        let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
        let sealed = cipher.encrypt(aes_gcm::Nonce::from_slice(&iv), b"s3cret".as_ref()).unwrap();
        let (data, tag) = sealed.split_at(sealed.len() - 16);
        let blob = format!("v1:{}:{}:{}", B64.encode(iv), B64.encode(tag), B64.encode(data));
        assert_eq!(legacy_decrypt(&key, &blob).as_deref(), Some("s3cret"));
        assert_eq!(legacy_decrypt(&[0u8; 32], &blob), None);

        let dir = std::env::temp_dir().join(format!("legacy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("secret.key"), key).unwrap();
        std::fs::write(
            dir.join("connections.json"),
            format!(r#"[{{"name":"Pi","host":"10.0.0.2","port":22,"username":"pi","authType":"password","password":"{blob}","startPath":"."}}]"#),
        )
        .unwrap();
        let servers = read_legacy(&dir).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].password.as_deref(), Some("s3cret"));
        assert_eq!(servers[0].connection.start_path, "~");
        let _ = std::fs::remove_dir_all(dir);
    }
}
