//! Binding a request's freshness and the server's key into a token's nonces.

use sha2::{Digest, Sha256};

/// What a client expects a token to carry: its own fresh nonce, and the hash of the key it will encrypt to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The client's fresh random nonce.
    pub client_nonce: [u8; 32],
    /// SHA-256 of the server's public key, as presented.
    pub key_hash: [u8; 32],
}

impl Binding {
    /// Binds `client_nonce` and the public key `key`.
    #[must_use]
    pub fn new(client_nonce: [u8; 32], key: &[u8]) -> Self {
        Self {
            client_nonce,
            key_hash: key_hash(key),
        }
    }

    /// The two nonces to request and expect, in order: the client nonce, then the key hash, each 64 lowercase hex
    /// characters (inside both documented nonce length limits).
    #[must_use]
    pub fn nonces(&self) -> [String; 2] {
        [hex::encode(self.client_nonce), hex::encode(self.key_hash)]
    }
}

/// SHA-256 of `key`.
#[must_use]
pub fn key_hash(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}
