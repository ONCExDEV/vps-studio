//! The product's name and identifiers in one place.

pub const APP_NAME: &str = "VPS Studio";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Folder name under the platform's data directory.
pub const DATA_FOLDER: &str = "vps-studio";
/// Name used for entries in the operating system's keychain.
pub const KEYCHAIN_SERVICE: &str = "dev.vpsstudio.app";
