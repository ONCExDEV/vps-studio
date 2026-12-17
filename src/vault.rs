//! Encrypted storage for passwords and passphrases.
//!
//! Every secret is encrypted with one random data key (XChaCha20-Poly1305).
//! Where that data key lives decides how strong the protection is:
//!
//! * `keychain` – in the operating system's credential store (Windows
//!   Credential Manager, macOS Keychain, Secret Service on Linux). Default.
//! * `file`     – in a private file next to the vault. Only used when no
//!   keychain is available; as safe as the user's account, no more.
//! * `password` – wrapped with a key derived from the app password
//!   (Argon2id). Nothing on disk can decrypt the vault without that password.
//!
//! Switching modes re-wraps the data key; the secrets themselves are untouched.

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AppError, AppResult};
use crate::{brand, paths};

const VAULT_FILE: &str = "vault.json";
const KEY_FILE: &str = "vault.key";
const KEYCHAIN_USER: &str = "vault-key";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VaultMode {
    Keychain,
    File,
    Password,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct KdfParams {
    salt: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct VaultFile {
    version: u32,
    mode: VaultMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<KdfParams>,
    /// The data key, encrypted with the password-derived key (password mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapped_key: Option<String>,
    #[serde(default)]
    entries: BTreeMap<String, String>,
}

pub struct Vault {
    path: PathBuf,
    file: VaultFile,
    key: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    pub mode: VaultMode,
    pub locked: bool,
    pub has_password: bool,
    pub keychain_available: bool,
}

fn keychain_disabled() -> bool {
    std::env::var("APP_KEYCHAIN").map(|v| v == "off").unwrap_or(false)
}

fn keychain_entry() -> Option<keyring::Entry> {
    if keychain_disabled() {
        return None;
    }
    keyring::Entry::new(brand::KEYCHAIN_SERVICE, KEYCHAIN_USER).ok()
}

fn keychain_read() -> Option<Zeroizing<[u8; 32]>> {
    let entry = keychain_entry()?;
    let text = Zeroizing::new(entry.get_password().ok()?);
    decode_key(&text)
}

fn keychain_write(key: &[u8; 32]) -> bool {
    let Some(entry) = keychain_entry() else { return false };
    let encoded = Zeroizing::new(B64.encode(key));
    entry.set_password(&encoded).is_ok() && keychain_read().is_some_and(|read| *read == *key)
}

fn keychain_delete() {
    if let Some(entry) = keychain_entry() {
        let _ = entry.delete_credential();
    }
}

fn decode_key(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new(B64.decode(text.trim()).ok()?);
    if bytes.len() != 32 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    bytes.zeroize();
    Some(key)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn seal(key: &[u8; 32], plain: &[u8]) -> String {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = random_bytes::<24>();
    let sealed = cipher.encrypt(XNonce::from_slice(&nonce), plain).expect("encryption cannot fail");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    B64.encode(out)
}

fn open(key: &[u8; 32], blob: &str) -> Option<Zeroizing<Vec<u8>>> {
    let raw = B64.decode(blob).ok()?;
    if raw.len() < 24 + 16 {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(XNonce::from_slice(&raw[..24]), &raw[24..]).ok().map(Zeroizing::new)
}

fn derive(password: &str, params: &KdfParams) -> AppResult<Zeroizing<[u8; 32]>> {
    let salt = B64.decode(&params.salt).map_err(|_| AppError::msg("The vault is damaged (salt)"))?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32)).map_err(|e| AppError::msg(e.to_string()))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(password.as_bytes(), &salt, out.as_mut()).map_err(|e| AppError::msg(e.to_string()))?;
    Ok(out)
}

fn new_kdf() -> KdfParams {
    // Light in debug builds so the test suite stays quick; OWASP-level in releases.
    let memory_kib = if cfg!(debug_assertions) { 8 * 1024 } else { 64 * 1024 };
    KdfParams { salt: B64.encode(random_bytes::<16>()), memory_kib, iterations: 3, parallelism: 1 }
}

impl Vault {
    /// Loads the vault, creating a new one on first start. A vault protected by
    /// a password comes back locked.
    pub fn load() -> AppResult<Self> {
        let path = paths::file(VAULT_FILE);
        let existing = match std::fs::read_to_string(&path) {
            Ok(text) => Some(serde_json::from_str::<VaultFile>(&text)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };

        let Some(file) = existing else {
            let mut vault = Vault {
                path,
                file: VaultFile { version: 1, mode: VaultMode::Keychain, kdf: None, wrapped_key: None, entries: BTreeMap::new() },
                key: Some(Zeroizing::new(random_bytes::<32>())),
            };
            vault.store_key_unprotected()?;
            vault.save()?;
            return Ok(vault);
        };

        let key = match file.mode {
            VaultMode::Password => None,
            VaultMode::Keychain => keychain_read().or_else(read_key_file),
            VaultMode::File => read_key_file().or_else(keychain_read),
        };
        if file.mode != VaultMode::Password && key.is_none() {
            return Err(AppError::msg(
                "The key for saved passwords could not be found (keychain entry or vault.key was removed). Saved passwords cannot be read; you can reset them in Settings → Security.",
            ));
        }
        Ok(Vault { path, file, key })
    }

    /// Stores the data key in the keychain, or in a private file when there is none.
    fn store_key_unprotected(&mut self) -> AppResult<()> {
        let key = self.key.as_ref().ok_or(AppError::Locked)?;
        if keychain_write(key) {
            self.file.mode = VaultMode::Keychain;
            let _ = std::fs::remove_file(paths::file(KEY_FILE));
        } else {
            paths::write_atomic(&paths::file(KEY_FILE), B64.encode(key.as_ref()).as_bytes())?;
            self.file.mode = VaultMode::File;
        }
        self.file.kdf = None;
        self.file.wrapped_key = None;
        Ok(())
    }

    fn save(&self) -> AppResult<()> {
        paths::write_atomic(&self.path, serde_json::to_string_pretty(&self.file)?.as_bytes())?;
        Ok(())
    }

    pub fn status(&self) -> VaultStatus {
        VaultStatus { mode: self.file.mode, locked: self.key.is_none(), has_password: self.file.mode == VaultMode::Password, keychain_available: keychain_entry().is_some() }
    }

    pub fn is_locked(&self) -> bool {
        self.key.is_none()
    }

    pub fn get(&self, name: &str) -> AppResult<Option<Zeroizing<String>>> {
        let key = self.key.as_ref().ok_or(AppError::Locked)?;
        let Some(blob) = self.file.entries.get(name) else { return Ok(None) };
        let plain = open(key, blob).ok_or_else(|| AppError::msg("A saved secret could not be decrypted"))?;
        Ok(Some(Zeroizing::new(String::from_utf8_lossy(&plain).into_owned())))
    }

    pub fn has(&self, name: &str) -> bool {
        self.file.entries.contains_key(name)
    }

    /// `None` removes the secret.
    pub fn set(&mut self, name: &str, value: Option<&str>) -> AppResult<()> {
        match value {
            Some(value) => {
                let key = self.key.as_ref().ok_or(AppError::Locked)?;
                let blob = seal(key, value.as_bytes());
                self.file.entries.insert(name.to_owned(), blob);
            }
            None => {
                self.file.entries.remove(name);
            }
        }
        self.save()
    }

    pub fn remove_prefix(&mut self, prefix: &str) -> AppResult<()> {
        self.file.entries.retain(|name, _| !name.starts_with(prefix));
        self.save()
    }

    /// Unlocks a password-protected vault. Also used to check the app password.
    pub fn unlock(&mut self, password: &str) -> AppResult<()> {
        if self.file.mode != VaultMode::Password {
            return Ok(());
        }
        let params = self.file.kdf.clone().ok_or_else(|| AppError::msg("The vault is damaged (no KDF)"))?;
        let wrapped = self.file.wrapped_key.clone().ok_or_else(|| AppError::msg("The vault is damaged (no key)"))?;
        let kek = derive(password, &params)?;
        let plain = open(&kek, &wrapped).ok_or_else(|| AppError::AuthFailed("Wrong password".into()))?;
        if plain.len() != 32 {
            return Err(AppError::msg("The vault is damaged (key length)"));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&plain);
        self.key = Some(key);
        Ok(())
    }

    /// Forgets the data key until the next unlock. Only meaningful with a password.
    pub fn lock(&mut self) {
        if self.file.mode == VaultMode::Password {
            self.key = None;
        }
    }

    /// Sets, changes (`Some`) or removes (`None`) the app password.
    pub fn set_password(&mut self, current: Option<&str>, new: Option<&str>) -> AppResult<()> {
        if self.file.mode == VaultMode::Password {
            let current = current.ok_or_else(|| AppError::AuthFailed("Enter the current password".into()))?;
            self.unlock(current)?;
        }
        let key = self.key.clone().ok_or(AppError::Locked)?;
        match new {
            Some(password) => {
                if password.chars().count() < 4 {
                    return Err(AppError::msg("Use at least 4 characters"));
                }
                let params = new_kdf();
                let kek = derive(password, &params)?;
                self.file.wrapped_key = Some(seal(&kek, key.as_ref()));
                self.file.kdf = Some(params);
                self.file.mode = VaultMode::Password;
                // The unprotected copies must go, or the password protects nothing.
                keychain_delete();
                let _ = std::fs::remove_file(paths::file(KEY_FILE));
            }
            None => self.store_key_unprotected()?,
        }
        self.save()
    }

    /// Throws every secret away and starts over (for a forgotten password).
    pub fn reset(&mut self) -> AppResult<()> {
        keychain_delete();
        let _ = std::fs::remove_file(paths::file(KEY_FILE));
        self.file = VaultFile { version: 1, mode: VaultMode::Keychain, kdf: None, wrapped_key: None, entries: BTreeMap::new() };
        self.key = Some(Zeroizing::new(random_bytes::<32>()));
        self.store_key_unprotected()?;
        self.save()
    }
}

fn read_key_file() -> Option<Zeroizing<[u8; 32]>> {
    let text = Zeroizing::new(std::fs::read_to_string(paths::file(KEY_FILE)).ok()?);
    decode_key(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempData;

    #[test]
    fn stores_and_reads_secrets_in_file_mode() {
        let _data = TempData::new();
        let mut vault = Vault::load().unwrap();
        assert_eq!(vault.status().mode, VaultMode::File, "keychain is off in tests");
        vault.set("conn:a:password", Some("hunter2")).unwrap();
        let again = Vault::load().unwrap();
        assert_eq!(again.get("conn:a:password").unwrap().unwrap().as_str(), "hunter2");
        let raw = std::fs::read_to_string(paths::file(VAULT_FILE)).unwrap();
        assert!(!raw.contains("hunter2"), "secrets are never stored in plain text");
    }

    #[test]
    fn password_mode_locks_and_unlocks() {
        let _data = TempData::new();
        let mut vault = Vault::load().unwrap();
        vault.set("s", Some("secret")).unwrap();
        vault.set_password(None, Some("correct horse")).unwrap();
        assert!(!paths::file(KEY_FILE).exists(), "unprotected key copy removed");

        let mut reopened = Vault::load().unwrap();
        assert!(reopened.is_locked());
        assert!(matches!(reopened.get("s"), Err(AppError::Locked)));
        assert!(matches!(reopened.unlock("wrong"), Err(AppError::AuthFailed(_))));
        reopened.unlock("correct horse").unwrap();
        assert_eq!(reopened.get("s").unwrap().unwrap().as_str(), "secret");

        reopened.lock();
        assert!(reopened.is_locked());
        reopened.unlock("correct horse").unwrap();
        assert!(reopened.set_password(Some("bad"), None).is_err());
        reopened.set_password(Some("correct horse"), None).unwrap();
        let plain = Vault::load().unwrap();
        assert!(!plain.is_locked());
        assert_eq!(plain.get("s").unwrap().unwrap().as_str(), "secret");
    }

    #[test]
    fn reset_forgets_everything() {
        let _data = TempData::new();
        let mut vault = Vault::load().unwrap();
        vault.set("x", Some("1")).unwrap();
        vault.set_password(None, Some("pass1234")).unwrap();
        vault.reset().unwrap();
        assert!(!vault.has("x"));
        assert_eq!(vault.status().mode, VaultMode::File);
    }
}
