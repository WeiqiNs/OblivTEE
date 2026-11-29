//! Why a token was refused: every check has its own variant, so a refusal names the check that failed.

/// A refused or unobtainable token.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestError {
    /// The token is not three base64url sections, or a section does not decode.
    #[error("malformed token: {0}")]
    Malformed(String),
    /// The header names an algorithm other than RS256.
    #[error("unsupported signing algorithm {0:?}; only RS256 is accepted")]
    Algorithm(String),
    /// The `x5c` chain is not exactly leaf, intermediate, root.
    #[error("the certificate chain must have exactly 3 certificates, found {0}")]
    ChainLength(usize),
    /// The chain's root is not the pinned root.
    #[error("the chain's root is not the pinned root certificate")]
    UntrustedRoot,
    /// A certificate's signature, issuer name or CA flag does not check out.
    #[error("certificate chain broken at {0}")]
    Chain(&'static str),
    /// A certificate is not valid at the verification time.
    #[error("{0} certificate is expired or not yet valid")]
    CertificateTime(&'static str),
    /// The JWT signature does not verify under the leaf certificate's key.
    #[error("the token signature does not verify")]
    Signature,
    /// The token is expired or not yet valid.
    #[error("the token is expired or not yet valid")]
    TokenTime,
    /// A claim does not satisfy the policy.
    #[error("claim {claim} is {found:?}, which the policy does not accept")]
    Claim {
        /// The claim checked.
        claim: &'static str,
        /// What the token carried.
        found: String,
    },
    /// The token does not carry the expected nonce (it is stale or replayed).
    #[error("the token does not carry this request's nonce")]
    Nonce,
    /// The token does not carry the hash of the presented key.
    #[error("the token does not bind the presented key")]
    KeyBinding,
    /// The attester could not produce a token.
    #[error("attester failed: {0}")]
    Attester(String),
}
