//! The `OblivTEE` server, meant to run inside a confidential VM: an oblivious record store reachable only through
//! HPKE-sealed queries, with an attestation endpoint that binds the server's key to the running image.

use std::sync::{Arc, Mutex, PoisonError};

use attest::{Attester, key_hash};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oram::RecordStore;
use protocol::{AttestationResponse, ServerKey, decode_request, encode_reply, open_request};
use serde::Deserialize;

/// Everything a request handler needs.
pub struct AppState {
    store: Mutex<Box<dyn RecordStore + Send>>,
    key: ServerKey,
    attester: Box<dyn Attester + Send + Sync>,
    audience: String,
    block_size: usize,
}

impl AppState {
    /// A server over `store` (blocks of `block_size` bytes), with a fresh HPKE key and `attester` issuing tokens for
    /// `audience`.
    #[must_use]
    pub fn new(
        store: Box<dyn RecordStore + Send>,
        block_size: usize,
        attester: Box<dyn Attester + Send + Sync>,
        audience: &str,
    ) -> Self {
        Self {
            store: Mutex::new(store),
            key: ServerKey::generate(),
            attester,
            audience: audience.to_owned(),
            block_size,
        }
    }
}

#[derive(Deserialize)]
struct NonceQuery {
    nonce: String,
}

async fn attestation(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NonceQuery>,
) -> Result<Json<AttestationResponse>, StatusCode> {
    let nonce: [u8; 32] = hex::decode(&query.nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let public_key = state.key.public_key();
    let nonces = [hex::encode(nonce), hex::encode(key_hash(&public_key))];
    let token = state
        .attester
        .token(&state.audience, &nonces)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(AttestationResponse {
        public_key: STANDARD.encode(public_key),
        token,
    }))
}

async fn query(State(state): State<Arc<AppState>>, body: Bytes) -> Result<Vec<u8>, StatusCode> {
    let (plaintext, reply_key) =
        open_request(&state.key, &body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let result = decode_request(&plaintext, state.block_size)
        .ok()
        .and_then(|(id, op)| {
            let mut store = state.store.lock().unwrap_or_else(PoisonError::into_inner);
            store.access(id, op).ok()
        });
    reply_key
        .seal(&encode_reply(result.as_deref(), state.block_size))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// The routes: `GET /attestation` and `POST /query`.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/attestation", get(attestation))
        .route("/query", post(query))
        .with_state(state)
}
