use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Error, Debug)]
pub enum Error {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Encryption error: {0}")]
    Crypto(String),

    #[error("Compression error: {0}")]
    Compression(String),

    #[error("Invalid file format: {0}")]
    InvalidFormat(String),

    #[error("Key error: {0}")]
    Key(String),

    #[error("Hash error: {0}")]
    Hash(String),

    #[error("Signature error: {0}")]
    Signature(String),

    #[error("Certificate error: {0}")]
    Certificate(String),

    #[error("Invalid magic number")]
    InvalidMagic,

    #[error("Unsupported version: {0}")]
    UnsupportedVersion(u8),

    #[error("Legacy .tcrypt v1 format is no longer supported; recreate the file with this version")]
    LegacyFormat,

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Invalid parameters: {0}")]
    InvalidParams(String),

    #[error("Usage error: {0}")]
    Usage(String),

    #[error("Invalid value for `{option}`: {message}")]
    Validation {
        option: String,
        message: String,
        hint: Option<String>,
    },

    #[error("Authentication failed")]
    AuthenticationFailed,

    #[error("Integrity check failed")]
    IntegrityCheckFailed,

    #[error("Cannot verify integrity: file does not contain a stored integrity hash")]
    MissingIntegrityHash,

    #[error("Walkdir error: {0}")]
    Walkdir(#[from] walkdir::Error),

    #[error("Strip prefix error")]
    StripPrefix,

    #[error("Graphical interface unavailable: {0}")]
    GuiUnavailable(String),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Usage(_) | Error::Validation { .. } => 2,
            Error::GuiUnavailable(_) => 1,
            _ => 1,
        }
    }

    pub fn hint(&self) -> Option<&str> {
        match self {
            Error::Validation { hint, .. } => hint.as_deref(),
            _ => None,
        }
    }
}

pub fn validation(option: impl Into<String>, message: impl Into<String>) -> Error {
    Error::Validation {
        option: option.into(),
        message: message.into(),
        hint: None,
    }
}

pub fn validation_with_hint(
    option: impl Into<String>,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> Error {
    Error::Validation {
        option: option.into(),
        message: message.into(),
        hint: Some(hint.into()),
    }
}

impl From<std::env::VarError> for Error {
    fn from(err: std::env::VarError) -> Self {
        Error::InvalidParams(format!("Environment variable error: {}", err))
    }
}

impl From<std::str::Utf8Error> for Error {
    fn from(err: std::str::Utf8Error) -> Self {
        Error::InvalidFormat(format!("UTF-8 error: {}", err))
    }
}

