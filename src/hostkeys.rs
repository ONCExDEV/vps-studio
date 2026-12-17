//! Trust-on-first-use host key checking, like OpenSSH. The app keeps its own
//! list and, when allowed, also accepts keys already present in the user's
//! `~/.ssh/known_hosts` (read only; that file is never written).

use std::collections::BTreeMap;

use russh::keys::ssh_key::PublicKey;
use russh::keys::HashAlg;
use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::{paths, store};

const FILE: &str = "known_hosts.json";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KnownHost {
    #[serde(default)]
    pub host: String,
    pub fingerprint: String,
    pub key_type: String,
    pub added_at: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum HostKeyCheck {
    Trusted,
    #[serde(rename_all = "camelCase")]
    Unknown {
        fingerprint: String,
        key_type: String,
    },
    #[serde(rename_all = "camelCase")]
    Changed {
        fingerprint: String,
        expected: String,
        key_type: String,
    },
}

pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

fn entry_name(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_lowercase()
    } else {
        format!("[{}]:{port}", host.to_lowercase())
    }
}

fn read_all() -> BTreeMap<String, KnownHost> {
    std::fs::read_to_string(paths::file(FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

fn write_all(map: &BTreeMap<String, KnownHost>) -> AppResult<()> {
    paths::write_atomic(&paths::file(FILE), serde_json::to_string_pretty(map)?.as_bytes())?;
    Ok(())
}

fn openssh_known_hosts() -> Option<std::path::PathBuf> {
    let path = paths::ssh_dir()?.join("known_hosts");
    path.exists().then_some(path)
}

pub fn check(host: &str, port: u16, key: &PublicKey, use_openssh: bool) -> HostKeyCheck {
    let fp = fingerprint(key);
    let key_type = key.algorithm().to_string();
    if let Some(known) = read_all().get(&entry_name(host, port)) {
        return if known.fingerprint == fp { HostKeyCheck::Trusted } else { HostKeyCheck::Changed { fingerprint: fp, expected: known.fingerprint.clone(), key_type } };
    }
    if use_openssh {
        if let Some(path) = openssh_known_hosts() {
            if let Ok(keys) = russh::keys::known_hosts::known_host_keys_path(host, port, &path) {
                if keys.iter().any(|(_, k)| k == key) {
                    let _ = remember(host, port, key, "openssh");
                    return HostKeyCheck::Trusted;
                }
                // OpenSSH knows a different key of the same type: that is a change, not a new host.
                if let Some((_, other)) = keys.iter().find(|(_, k)| k.algorithm() == key.algorithm()) {
                    return HostKeyCheck::Changed { fingerprint: fp, expected: fingerprint(other), key_type };
                }
            }
        }
    }
    HostKeyCheck::Unknown { fingerprint: fp, key_type }
}

pub fn remember(host: &str, port: u16, key: &PublicKey, source: &str) -> AppResult<()> {
    let mut map = read_all();
    map.insert(
        entry_name(host, port),
        KnownHost { host: entry_name(host, port), fingerprint: fingerprint(key), key_type: key.algorithm().to_string(), added_at: store::now_ms(), source: source.into() },
    );
    write_all(&map)
}

pub fn forget(name: &str) -> AppResult<()> {
    let mut map = read_all();
    map.remove(name);
    write_all(&map)
}

pub fn list() -> Vec<KnownHost> {
    read_all()
        .into_iter()
        .map(|(name, mut entry)| {
            entry.host = name;
            entry
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempData;

    fn key(seed: u8) -> PublicKey {
        let private = russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]));
        private.public_key().clone()
    }

    #[test]
    fn first_use_then_trusted_then_changed() {
        let _data = TempData::new();
        let (a, b) = (key(1), key(2));
        assert!(matches!(check("Example.com", 22, &a, false), HostKeyCheck::Unknown { .. }));
        remember("example.com", 22, &a, "user").unwrap();
        assert_eq!(check("EXAMPLE.com", 22, &a, false), HostKeyCheck::Trusted, "host names are case-insensitive");
        match check("example.com", 22, &b, false) {
            HostKeyCheck::Changed { expected, .. } => assert_eq!(expected, fingerprint(&a)),
            other => panic!("expected a change, got {other:?}"),
        }
        assert!(matches!(check("example.com", 2222, &a, false), HostKeyCheck::Unknown { .. }), "ports are separate");
        assert_eq!(list().len(), 1);
        forget("example.com").unwrap();
        assert!(list().is_empty());
    }

    #[test]
    fn fingerprints_look_like_openssh() {
        assert!(fingerprint(&key(3)).starts_with("SHA256:"));
    }
}
