use thiserror::Error;

/// Process exit codes defined by the Grove v2 CLI contract (§5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Success = 0,
    Operational = 1,
    Usage = 2,
    SafetyRefusal = 3,
    TrustRefusal = 10,
}

impl ExitCode {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Top-level error type mapping domain failures to spec exit codes.
#[derive(Debug, Error)]
pub enum GroveError {
    #[error("{0}")]
    Operational(String),

    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    SafetyRefusal(String),

    #[error("{0}")]
    TrustRefusal(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Exact exit status propagated from a chained hook such as `post-checkout.grove-orig` (§6.1).
    #[error("chained hook exited with status {0}")]
    PassthroughExit(i32),
}

impl GroveError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::Operational(_) | Self::Io(_) => ExitCode::Operational,
            Self::Usage(_) => ExitCode::Usage,
            Self::SafetyRefusal(_) => ExitCode::SafetyRefusal,
            Self::TrustRefusal(_) => ExitCode::TrustRefusal,
            Self::PassthroughExit(0) => ExitCode::Success,
            Self::PassthroughExit(_) => ExitCode::Operational,
        }
    }
}

impl From<&GroveError> for ExitCode {
    fn from(err: &GroveError) -> Self {
        err.exit_code()
    }
}
