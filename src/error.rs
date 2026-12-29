use thiserror::Error;

/// Deterministic process exit codes for human, script, and AI agent callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    Usage = 2,
    Auth = 3,
    Policy = 4,
    Network = 5,
    Lock = 6,
}

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

#[derive(Debug, Error)]
pub enum ZecliError {
    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    Auth(String),

    #[error("policy rejected ({rule}): attempted {attempted}, limit {limit}")]
    Policy {
        rule: String,
        limit: String,
        attempted: String,
    },

    #[error("{0}")]
    Network(String),

    #[error("{0}")]
    Lock(String),

    #[error("{0}")]
    Storage(String),

    #[error("{0}")]
    NotFound(String),
}

impl ZecliError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            ZecliError::Usage(_) | ZecliError::NotFound(_) => ExitCode::Usage,
            ZecliError::Auth(_) => ExitCode::Auth,
            ZecliError::Policy { .. } => ExitCode::Policy,
            ZecliError::Network(_) => ExitCode::Network,
            ZecliError::Lock(_) => ExitCode::Lock,
            ZecliError::Storage(_) => ExitCode::Usage,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            ZecliError::Usage(_) => "USAGE_ERROR",
            ZecliError::Auth(_) => "AUTH_ERROR",
            ZecliError::Policy { .. } => "POLICY_REJECTED",
            ZecliError::Network(_) => "NETWORK_ERROR",
            ZecliError::Lock(_) => "LOCK_CONTENTION",
            ZecliError::Storage(_) => "STORAGE_ERROR",
            ZecliError::NotFound(_) => "NOT_FOUND",
        }
    }
}

pub type Result<T> = std::result::Result<T, ZecliError>;
