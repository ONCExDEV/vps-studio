//! One error type for everything the frontend can receive. It serializes to
//! `{ code, message }` so the UI can react to the kind of failure (for example
//! asking for a password again) instead of parsing message text.

use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    Message(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
    #[error("Authentication failed: {0}")]
    AuthFailed(String),
    #[error("{0}")]
    HostKey(String),
    #[error("The connection was cancelled")]
    Cancelled,
    #[error("This session is no longer connected")]
    SessionClosed,
    #[error("The app is locked")]
    Locked,
    #[error("{0}")]
    Timeout(String),
    #[error("{0}")]
    Io(String),
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            AppError::Message(_) => "error",
            AppError::NotFound(_) => "not_found",
            AppError::PermissionDenied(_) => "permission_denied",
            AppError::AuthFailed(_) => "auth_failed",
            AppError::HostKey(_) => "host_key",
            AppError::Cancelled => "cancelled",
            AppError::SessionClosed => "session_closed",
            AppError::Locked => "locked",
            AppError::Timeout(_) => "timeout",
            AppError::Io(_) => "io",
        }
    }

    pub fn msg(text: impl Into<String>) -> Self {
        AppError::Message(text.into())
    }
}

impl Serialize for AppError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("AppError", 2)?;
        state.serialize_field("code", self.code())?;
        state.serialize_field("message", &self.to_string())?;
        state.end()
    }
}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => AppError::NotFound(error.to_string()),
            std::io::ErrorKind::PermissionDenied => AppError::PermissionDenied(error.to_string()),
            _ => AppError::Io(error.to_string()),
        }
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        AppError::Message(format!("Invalid data: {error}"))
    }
}

impl From<russh::Error> for AppError {
    fn from(error: russh::Error) -> Self {
        match error {
            russh::Error::Disconnect | russh::Error::SendError | russh::Error::RecvError => AppError::SessionClosed,
            russh::Error::ConnectionTimeout | russh::Error::KeepaliveTimeout | russh::Error::InactivityTimeout => AppError::Timeout("The server stopped responding".into()),
            other => AppError::Message(other.to_string()),
        }
    }
}

impl From<russh_sftp::client::error::Error> for AppError {
    fn from(error: russh_sftp::client::error::Error) -> Self {
        use russh_sftp::client::error::Error as E;
        use russh_sftp::protocol::StatusCode;
        match error {
            E::Status(status) => match status.status_code {
                StatusCode::NoSuchFile => AppError::NotFound(status.error_message),
                StatusCode::PermissionDenied => AppError::PermissionDenied(status.error_message),
                _ => AppError::Message(if status.error_message.is_empty() { format!("{:?}", status.status_code) } else { status.error_message }),
            },
            E::Timeout => AppError::Timeout("The file operation timed out".into()),
            other => AppError::Message(other.to_string()),
        }
    }
}

pub type AppResult<T> = Result<T, AppError>;
