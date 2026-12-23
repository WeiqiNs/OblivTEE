//! `OblivTEE`'s wire format.
//!
//! - `GET /attestation?nonce=<64 hex>` returns an [`AttestationResponse`]: the server's HPKE public key and an
//!   attestation token whose nonces bind the client's nonce and the key's hash.
//! - `POST /query` carries an HPKE-sealed request (RFC 9180 base mode: X25519, HKDF-SHA256, ChaCha20-Poly1305) and
//!   returns the reply sealed under a key exported from the same HPKE context, so only that client can read it.
//!
//! Requests and replies have one fixed size per store: a read carries a zero block, so reads and writes, and every
//! reply, look alike on the wire.

use chacha20poly1305::ChaCha20Poly1305 as ResponseAead;
use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use oram::{Choice, Op};
use serde::{Deserialize, Serialize};

type Kem = X25519HkdfSha256;

/// The HPKE `info` string binding contexts to this protocol and version.
pub const INFO: &[u8] = b"oblivtee v1 query";

const RESPONSE_EXPORT: &[u8] = b"oblivtee v1 response key";
const ENCAPPED_LEN: usize = 32;
const STATUS_OK: u8 = 0;
const STATUS_ERROR: u8 = 1;

/// Why a message could not be built or read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The public key or encapsulated key is not a valid X25519 point encoding.
    #[error("invalid key")]
    Key,
    /// A message failed to decrypt or authenticate.
    #[error("decryption failed")]
    Decrypt,
    /// A message has the wrong length or an unknown tag.
    #[error("malformed message")]
    Malformed,
    /// The server could not serve the request.
    #[error("the server refused the request")]
    Refused,
}

/// The server's response to `GET /attestation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationResponse {
    /// The server's HPKE public key, standard base64.
    pub public_key: String,
    /// The attestation token.
    pub token: String,
}

/// The server's HPKE key pair, generated in the VM at startup and never persisted.
pub struct ServerKey {
    secret: <Kem as hpke::Kem>::PrivateKey,
    public: <Kem as hpke::Kem>::PublicKey,
}

impl std::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKey").finish_non_exhaustive()
    }
}

impl ServerKey {
    /// A fresh key pair from the OS RNG.
    #[must_use]
    pub fn generate() -> Self {
        let (secret, public) = Kem::gen_keypair();
        Self { secret, public }
    }

    /// The public key's encoding: what the attestation binds and clients encrypt to.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public.to_bytes().to_vec()
    }
}

/// The symmetric key for one reply, exported from the request's HPKE context.
pub struct ResponseKey([u8; 32]);

impl ResponseKey {
    fn aead(&self) -> ResponseAead {
        ResponseAead::new(&self.0.into())
    }

    /// Seals the reply under a fixed nonce. The key is derived from the request's HPKE context, so it is unique per
    /// request only while requests are not replayed; see the README's "Known limitations".
    ///
    /// # Errors
    /// Never in practice ([`ProtocolError::Decrypt`] if the AEAD refuses).
    pub fn seal(&self, reply: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.aead()
            .encrypt(
                &[0u8; 12].into(),
                Payload {
                    msg: reply,
                    aad: INFO,
                },
            )
            .map_err(|_| ProtocolError::Decrypt)
    }

    /// Opens a reply sealed with [`ResponseKey::seal`].
    ///
    /// # Errors
    /// [`ProtocolError::Decrypt`] if it does not authenticate.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.aead()
            .decrypt(
                &[0u8; 12].into(),
                Payload {
                    msg: sealed,
                    aad: INFO,
                },
            )
            .map_err(|_| ProtocolError::Decrypt)
    }
}

/// Seals `plaintext` to the server's public key; returns the wire message and the key its reply will be sealed with.
///
/// # Errors
/// [`ProtocolError::Key`] for an invalid public key.
pub fn seal_request(
    public_key: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, ResponseKey), ProtocolError> {
    let public =
        <Kem as hpke::Kem>::PublicKey::from_bytes(public_key).map_err(|_| ProtocolError::Key)?;
    let (encapped, mut context) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeS::Base, &public, INFO)
            .map_err(|_| ProtocolError::Key)?;
    let ciphertext = context
        .seal(plaintext, &[])
        .map_err(|_| ProtocolError::Decrypt)?;
    let mut key = [0u8; 32];
    context
        .export(RESPONSE_EXPORT, &mut key)
        .map_err(|_| ProtocolError::Decrypt)?;
    let mut wire = encapped.to_bytes().to_vec();
    wire.extend_from_slice(&ciphertext);
    Ok((wire, ResponseKey(key)))
}

/// Opens a request sealed with [`seal_request`]; returns the plaintext and the key to seal the reply with.
///
/// # Errors
/// [`ProtocolError::Malformed`] or [`ProtocolError::Decrypt`].
pub fn open_request(
    server: &ServerKey,
    wire: &[u8],
) -> Result<(Vec<u8>, ResponseKey), ProtocolError> {
    let (encapped, ciphertext) = wire
        .split_at_checked(ENCAPPED_LEN)
        .ok_or(ProtocolError::Malformed)?;
    let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(encapped)
        .map_err(|_| ProtocolError::Malformed)?;
    let mut context = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &server.secret,
        &encapped,
        INFO,
    )
    .map_err(|_| ProtocolError::Decrypt)?;
    let plaintext = context
        .open(ciphertext, &[])
        .map_err(|_| ProtocolError::Decrypt)?;
    let mut key = [0u8; 32];
    context
        .export(RESPONSE_EXPORT, &mut key)
        .map_err(|_| ProtocolError::Decrypt)?;
    Ok((plaintext, ResponseKey(key)))
}

/// Encodes a request as tag (0 read, 1 write), id, then `block_size` bytes (zeros for a read): one size for both.
///
/// # Errors
/// [`ProtocolError::Malformed`] if a write's block is not `block_size` bytes.
pub fn encode_request(id: u64, op: &Op, block_size: usize) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(9 + block_size);
    match op {
        Op::Read => {
            out.push(0);
            out.extend_from_slice(&id.to_le_bytes());
            out.resize(9 + block_size, 0);
        }
        Op::Write(data) if data.len() == block_size => {
            out.push(1);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(data);
        }
        Op::Write(_) => return Err(ProtocolError::Malformed),
    }
    Ok(out)
}

/// Decodes [`encode_request`]'s format into the id, whether it is a write, and the block. The operation stays a mask
/// and a read's block is copied like a write's, so the server does not reveal which one it decoded.
///
/// # Errors
/// [`ProtocolError::Malformed`] for a wrong length or tag.
pub fn decode_request(
    bytes: &[u8],
    block_size: usize,
) -> Result<(u64, Choice, Vec<u8>), ProtocolError> {
    if bytes.len() != 9 + block_size {
        return Err(ProtocolError::Malformed);
    }
    let Some((&tag, rest)) = bytes.split_first() else {
        return Err(ProtocolError::Malformed);
    };
    let (id, data) = rest.split_at(8);
    let mut word = [0u8; 8];
    word.copy_from_slice(id);
    let id = u64::from_le_bytes(word);
    if tag > 1 {
        return Err(ProtocolError::Malformed);
    }
    Ok((id, Choice::from(tag), data.to_vec()))
}

/// Encodes a reply: a status byte then `block_size` bytes (zeros on error), one size for success and failure.
#[must_use]
pub fn encode_reply(result: Option<&[u8]>, block_size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + block_size);
    match result {
        Some(block) if block.len() == block_size => {
            out.push(STATUS_OK);
            out.extend_from_slice(block);
        }
        Some(_) | None => {
            out.push(STATUS_ERROR);
            out.resize(1 + block_size, 0);
        }
    }
    out
}

/// Decodes [`encode_reply`]'s format.
///
/// # Errors
/// [`ProtocolError::Refused`] for an error reply, [`ProtocolError::Malformed`] for a wrong length.
pub fn decode_reply(bytes: &[u8], block_size: usize) -> Result<Vec<u8>, ProtocolError> {
    match bytes.split_first() {
        Some((&STATUS_OK, block)) if block.len() == block_size => Ok(block.to_vec()),
        Some((&STATUS_ERROR, block)) if block.len() == block_size => Err(ProtocolError::Refused),
        _ => Err(ProtocolError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(request: &[u8]) -> (u64, bool, Vec<u8>) {
        let (id, is_write, data) = decode_request(request, 4).unwrap();
        (id, is_write.into(), data)
    }

    #[test]
    fn a_sealed_request_and_its_reply_round_trip_and_only_the_server_can_open_it() {
        let server = ServerKey::generate();
        let request = encode_request(5, &Op::Write(vec![9; 4]), 4).unwrap();
        let (wire, client_key) = seal_request(&server.public_key(), &request).unwrap();
        let (opened, server_key) = open_request(&server, &wire).unwrap();
        assert_eq!(decoded(&opened), (5, true, vec![9; 4]));
        let reply = server_key
            .seal(&encode_reply(Some(&[1, 2, 3, 4]), 4))
            .unwrap();
        assert_eq!(
            decode_reply(&client_key.open(&reply).unwrap(), 4).unwrap(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(
            open_request(&ServerKey::generate(), &wire).err(),
            Some(ProtocolError::Decrypt)
        );
        let (other_wire, other_client_key) = seal_request(&server.public_key(), &request).unwrap();
        let (_, other_server_key) = open_request(&server, &other_wire).unwrap();
        let other_reply = other_server_key.seal(&encode_reply(None, 4)).unwrap();
        assert_eq!(
            client_key.open(&other_reply).err(),
            Some(ProtocolError::Decrypt)
        );
        assert!(other_client_key.open(&other_reply).is_ok());
    }

    #[test]
    fn reads_writes_and_replies_have_one_size() {
        let read = encode_request(1, &Op::Read, 16).unwrap();
        let write = encode_request(1, &Op::Write(vec![7; 16]), 16).unwrap();
        assert_eq!(read.len(), write.len());
        let server = ServerKey::generate();
        let (a, _) = seal_request(&server.public_key(), &read).unwrap();
        let (b, _) = seal_request(&server.public_key(), &write).unwrap();
        assert_eq!(a.len(), b.len());
        assert_eq!(
            encode_reply(Some(&[0; 16]), 16).len(),
            encode_reply(None, 16).len()
        );
        assert_eq!(
            decode_reply(&encode_reply(None, 16), 16),
            Err(ProtocolError::Refused)
        );
    }

    #[test]
    fn requests_of_the_wrong_shape_are_refused() {
        assert_eq!(
            encode_request(1, &Op::Write(vec![1; 3]), 4),
            Err(ProtocolError::Malformed)
        );
        assert_eq!(
            decoded(&encode_request(9, &Op::Read, 4).unwrap()),
            (9, false, vec![0; 4])
        );
        assert_eq!(
            decode_request(&[0; 12], 4).err(),
            Some(ProtocolError::Malformed)
        );
        let mut bad_tag = encode_request(1, &Op::Read, 4).unwrap();
        bad_tag[0] = 2;
        assert_eq!(
            decode_request(&bad_tag, 4).err(),
            Some(ProtocolError::Malformed)
        );
    }

    #[test]
    fn replies_of_the_wrong_length_are_refused() {
        assert_eq!(encode_reply(Some(&[1, 2, 3]), 4), encode_reply(None, 4));
        assert_eq!(decode_reply(&[0; 4], 4), Err(ProtocolError::Malformed));
        assert_eq!(decode_reply(&[1; 4], 4), Err(ProtocolError::Malformed));
        assert_eq!(decode_reply(&[0; 6], 4), Err(ProtocolError::Malformed));
    }
}
