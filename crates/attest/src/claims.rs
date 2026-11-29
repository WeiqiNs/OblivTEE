//! The Confidential Space claims this project relies on (the token carries more; unknown claims are ignored).

use serde::{Deserialize, Serialize};

/// `eat_nonce`: one string or an array of strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Nonces {
    /// A single nonce.
    One(String),
    /// Several nonces.
    Many(Vec<String>),
}

impl Nonces {
    /// Whether `nonce` is among them.
    #[must_use]
    pub fn contains(&self, nonce: &str) -> bool {
        match self {
            Self::One(only) => only == nonce,
            Self::Many(all) => all.iter().any(|n| n == nonce),
        }
    }
}

/// `submods.container`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    /// The workload image's digest, `sha256:...`.
    #[serde(default)]
    pub image_digest: String,
    /// The image reference it was pulled by.
    #[serde(default)]
    pub image_reference: String,
}

/// `submods.confidential_space`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialSpace {
    /// The image's support level: `EXPERIMENTAL`, `USABLE`, `STABLE`, `LATEST`.
    #[serde(default)]
    pub support_attributes: Vec<String>,
}

/// `submods`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submods {
    /// The workload container.
    #[serde(default)]
    pub container: Container,
    /// The Confidential Space image.
    #[serde(default)]
    pub confidential_space: ConfidentialSpace,
}

/// `tdx`: Google's assessment of the Intel TDX attester's trusted computing base.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tdx {
    /// `UpToDate` when the platform's TDX firmware has every security fix Intel lists.
    #[serde(default)]
    pub gcp_attester_tcb_status: String,
    /// The TCB date the status refers to.
    #[serde(default)]
    pub gcp_attester_tcb_date: String,
    /// Intel's TCB evaluation data number.
    #[serde(default)]
    pub tcb_evaluation_data_number: u64,
}

/// The token's claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Issuer.
    pub iss: String,
    /// Audience.
    pub aud: String,
    /// Expiry, seconds since the epoch.
    pub exp: u64,
    /// Not valid before, seconds since the epoch.
    pub nbf: u64,
    /// Issued at, seconds since the epoch.
    pub iat: u64,
    /// The request's nonces.
    pub eat_nonce: Nonces,
    /// The hardware: `GCP_INTEL_TDX`, `GCP_AMD_SEV`, ...
    pub hwmodel: String,
    /// The software: `CONFIDENTIAL_SPACE` for the launcher.
    pub swname: String,
    /// `disabled-since-boot` on the production image.
    pub dbgstat: String,
    /// Secure boot (always true on Confidential Space).
    pub secboot: bool,
    /// Sub-module claims.
    #[serde(default)]
    pub submods: Submods,
    /// TDX trusted computing base status (TDX tokens only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<Tdx>,
}
