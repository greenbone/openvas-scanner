// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use std::fmt::Display;

#[derive(Debug, Clone, Copy)]
pub enum DBViolation {
    UniqueViolation,
    ForeignKeyViolation,
    NotNullViolation,
    CheckViolation,
    Unknown,
}

impl AsRef<str> for DBViolation {
    fn as_ref(&self) -> &str {
        match self {
            DBViolation::UniqueViolation => "UniqueViolation",
            DBViolation::ForeignKeyViolation => "ForeignKeyViolation",
            DBViolation::NotNullViolation => "NotNullViolation",
            DBViolation::CheckViolation => "CheckViolation",
            DBViolation::Unknown => "Unknown",
        }
    }
}

impl Display for DBViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_ref())
    }
}
// 5,   // https://sqlite.org/rescode.html#busy
// 6,   // https://sqlite.org/rescode.html#locked
// 513, // https://sqlite.org/rescode.html#error_retry
// 517, // https://sqlite.org/rescode.html#busy_snapshot
// 773, // https://sqlite.org/rescode.html#busy_timeout
//

#[derive(Debug, Clone)]
pub enum InfrastructureReason {
    Busy,
    Locked,
    RetryError(String),
    Error(String),
}

impl Display for InfrastructureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InfrastructureReason::Busy => write!(f, "busy"),
            InfrastructureReason::Locked => write!(f, "locked"),
            InfrastructureReason::RetryError(s) => write!(f, "retry: {}", s),
            InfrastructureReason::Error(s) => write!(f, "{}", s),
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum DAOError {
    #[error("DB violation: {0}")]
    DBViolation(DBViolation),
    #[error("Not found")]
    NotFound,
    #[error("Corrupt data")]
    Corrupt,
    #[error("DB: {0}")]
    Infrastructure(InfrastructureReason),
}
