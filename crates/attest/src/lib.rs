//! Attestation for `OblivTEE`: verifying Google Cloud Confidential Space PKI tokens, binding a server's encryption
//! key into them, and (with the `simulated` feature) issuing tokens in the same format for local development.
//!
//! The format and claims follow `docs/attestation.md`. One verifier checks simulated and real tokens alike; only the
//! pinned root certificate differs.

mod binding;
mod claims;
mod confidential_space;
mod error;
#[cfg(feature = "simulated")]
mod simulated;
mod verify;

pub use binding::{Binding, key_hash};
pub use claims::Claims;
pub use confidential_space::{ConfidentialSpace, LAUNCHER_SOCKET};
pub use error::AttestError;
#[cfg(feature = "simulated")]
pub use simulated::{ClaimOverrides, Simulated};
pub use verify::{Policy, VerifiedClaims, verify};

/// The issuer of Google Cloud Attestation tokens.
pub const GOOGLE_ISSUER: &str = "https://confidentialcomputing.googleapis.com";

/// Produces attestation tokens for the running workload.
pub trait Attester {
    /// A PKI token for `audience` carrying `nonces` (lowercase hex strings) in `eat_nonce`.
    ///
    /// # Errors
    /// Whatever prevents obtaining a token.
    fn token(&self, audience: &str, nonces: &[String]) -> Result<String, AttestError>;
}
