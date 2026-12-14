//! Typed error hierarchy and structured HTTP error envelope for `veriboot-core` v2.0.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Convenience result alias for `veriboot-core` operations.
pub type CoreResult<T> = std::result::Result<T, VeribootError>;

/// Canonical JSON error payload returned by the Axum HTTP API on error responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    /// Stable machine-readable `SCREAMING_SNAKE_CASE` error code.
    pub code: String,
    /// Concise human-readable diagnostic message.
    pub error: String,
}

/// Top-level error enum covering TPM 2.0, firmware auditing, policy, ledger, CLI, and HTTP I/O.
#[derive(Debug, Error)]
pub enum VeribootError {
    /// Underlying `tpm2-core` Root-of-Trust error.
    #[error("TPM 2.0 error: {0}")]
    Tpm(#[from] tpm2_core::TpmError),

    /// Underlying `firmware-audit` SPI-flash / Secure Boot / isolation / CVM error.
    #[error("firmware audit error: {0}")]
    Firmware(#[from] firmware_audit::FirmwareError),

    /// Caller requested a scenario identifier not in the built-in 12-scenario catalog.
    #[error("unknown attestation scenario `{0}`")]
    UnknownScenario(String),

    /// Caller requested a Zero-Trust policy profile outside the built-in 3 profiles.
    #[error("unknown zero-trust policy profile `{0}`")]
    UnknownPolicyProfile(String),

    /// Caller requested an unsupported fleet size (supported values: `8` or `16`).
    #[error("unsupported fleet_size `{0}` (expected 8 or 16)")]
    InvalidFleetSize(usize),

    /// Caller supplied a malformed hexadecimal nonce (expected 64 hex chars / 32 bytes).
    #[error("invalid verifier nonce_hex: {0}")]
    InvalidNonceHex(String),

    /// Caller supplied invalid or oversized custom SPI-flash hexadecimal bytes.
    #[error("invalid spi_image_hex: {0}")]
    InvalidSpiHex(String),

    /// RFC 6962 BLAKE3/Ed25519 transparency ledger invariant or proof error.
    #[error("transparency ledger error: {0}")]
    Ledger(String),

    /// JSON serialization or deserialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Standard filesystem or socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// HTTP daemon bind or runtime failure.
    #[error("server error: {0}")]
    Server(String),
}

impl VeribootError {
    /// Maps this error to its HTTP status code and stable machine-readable code.
    #[must_use]
    pub fn http_status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::UnknownScenario(_) => (StatusCode::BAD_REQUEST, "UNKNOWN_SCENARIO"),
            Self::UnknownPolicyProfile(_) => (StatusCode::BAD_REQUEST, "UNKNOWN_POLICY_PROFILE"),
            Self::InvalidFleetSize(_) => (StatusCode::BAD_REQUEST, "INVALID_FLEET_SIZE"),
            Self::InvalidNonceHex(_) => (StatusCode::BAD_REQUEST, "INVALID_NONCE_HEX"),
            Self::InvalidSpiHex(_) => (StatusCode::BAD_REQUEST, "INVALID_SPI_HEX"),
            Self::Firmware(firmware_audit::FirmwareError::UnknownScenario(_)) => {
                (StatusCode::BAD_REQUEST, "UNKNOWN_SCENARIO")
            }
            Self::Tpm(_) => (StatusCode::INTERNAL_SERVER_ERROR, "TPM_ERROR"),
            Self::Firmware(_) => (StatusCode::INTERNAL_SERVER_ERROR, "FIRMWARE_AUDIT_ERROR"),
            Self::Ledger(_) => (StatusCode::INTERNAL_SERVER_ERROR, "LEDGER_ERROR"),
            Self::Json(_) => (StatusCode::BAD_REQUEST, "INVALID_JSON"),
            Self::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "IO_ERROR"),
            Self::Server(_) => (StatusCode::INTERNAL_SERVER_ERROR, "SERVER_ERROR"),
        }
    }
}

impl IntoResponse for VeribootError {
    fn into_response(self) -> Response {
        let (status, code) = self.http_status_and_code();
        let body = ApiErrorResponse {
            code: code.to_owned(),
            error: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
