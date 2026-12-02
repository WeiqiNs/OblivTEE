//! The `OblivTEE` client: verify the server's attestation first, then send only HPKE-sealed, fixed-size queries to
//! the key that attestation bound. Nothing about a query leaves the client before verification succeeds.

use std::time::SystemTime;

use attest::{AttestError, Binding, Policy, VerifiedClaims, verify};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oram::Op;
use protocol::{AttestationResponse, ProtocolError, decode_reply, encode_request, seal_request};
use rand::Rng;

/// Why a session could not be established or a query failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The server's attestation was refused; no query was sent.
    #[error("attestation refused: {0}")]
    Attestation(#[from] AttestError),
    /// Transport failure.
    #[error("HTTP: {0}")]
    Http(String),
    /// A message could not be built or read, or the server refused the query.
    #[error("protocol: {0}")]
    Protocol(#[from] ProtocolError),
}

fn http(error: impl std::fmt::Display) -> ClientError {
    ClientError::Http(error.to_string())
}

/// A verified connection to one server. Requests reuse the session's connections (one HTTP agent per session).
#[derive(Debug)]
pub struct Session {
    agent: ureq::Agent,
    base_url: String,
    public_key: Vec<u8>,
    block_size: usize,
    claims: VerifiedClaims,
}

impl Session {
    /// Fetches the server's attestation with a fresh nonce and verifies it against `policy`; the session then only
    /// ever encrypts to the key the token binds.
    ///
    /// # Errors
    /// [`ClientError::Attestation`] if any check fails; transport and decoding errors.
    pub fn connect(
        base_url: &str,
        policy: &Policy,
        block_size: usize,
    ) -> Result<Self, ClientError> {
        let mut nonce = [0u8; 32];
        rand::rng().fill_bytes(&mut nonce);
        let agent = ureq::Agent::new_with_defaults();
        let body = agent
            .get(format!("{base_url}/attestation"))
            .query("nonce", hex::encode(nonce))
            .call()
            .map_err(http)?
            .into_body()
            .read_to_string()
            .map_err(http)?;
        let response: AttestationResponse = serde_json::from_str(&body).map_err(http)?;
        let public_key = STANDARD.decode(&response.public_key).map_err(http)?;
        let claims = verify(
            &response.token,
            policy,
            &Binding::new(nonce, &public_key),
            SystemTime::now(),
        )?;
        Ok(Self {
            agent,
            base_url: base_url.to_owned(),
            public_key,
            block_size,
            claims,
        })
    }

    /// The verified attestation claims.
    #[must_use]
    pub fn claims(&self) -> &VerifiedClaims {
        &self.claims
    }

    /// Reads record `id` (writing `op`'s bytes if it is a write) and returns its previous contents.
    ///
    /// # Errors
    /// Transport errors, or [`ClientError::Protocol`] if the server refused or the reply does not authenticate.
    pub fn access(&self, id: u64, op: &Op) -> Result<Vec<u8>, ClientError> {
        let request = encode_request(id, op, self.block_size)?;
        let (wire, reply_key) = seal_request(&self.public_key, &request)?;
        let sealed = self
            .agent
            .post(format!("{}/query", self.base_url))
            .send(&wire[..])
            .map_err(http)?
            .into_body()
            .read_to_vec()
            .map_err(http)?;
        Ok(decode_reply(&reply_key.open(&sealed)?, self.block_size)?)
    }
}
