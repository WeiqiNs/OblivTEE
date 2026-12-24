//! The `OblivTEE` server, meant to run inside a confidential VM: an oblivious record store reachable only through
//! HPKE-sealed queries, with an attestation endpoint that binds the server's key to the running image.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use attest::{Attester, key_hash};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oram::{Choice, RecordStore};
use protocol::{AttestationResponse, ServerKey, decode_request, encode_reply, open_request};
use serde::Deserialize;

/// Everything a request handler needs.
pub struct AppState {
    store: Mutex<Box<dyn RecordStore + Send>>,
    key: ServerKey,
    attester: Box<dyn Attester + Send + Sync>,
    audience: String,
    block_size: usize,
    /// Whether a store failure has been logged.
    failed: AtomicBool,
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
            failed: AtomicBool::new(false),
        }
    }
}

impl AppState {
    /// Runs one decoded query against the store. A request that is malformed or names a record out of range still
    /// costs one real access (a read of record 0) so that it leaves the same storage trace as a valid one; it gets
    /// the error reply. A panic while the store was locked refuses every later query, like a poisoned store.
    fn serve(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut store = self.store.lock().ok()?;
        let valid = decode_request(plaintext, self.block_size)
            .ok()
            .filter(|(id, ..)| *id < store.num_blocks());
        let served = valid.is_some();
        let (id, is_write, data) =
            valid.unwrap_or_else(|| (0, Choice::from(0), vec![0; self.block_size]));
        let result = store.access_select(id, is_write, &data);
        if let Err(error) = &result
            && error.is_failure()
            && !self.failed.swap(true, Ordering::Relaxed)
        {
            eprintln!("oblivtee-server: the store failed and refuses further queries: {error}");
        }
        result.ok().filter(|_| served)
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
    // The attester may block on the launcher's socket; keep it off the async workers.
    let token = tokio::task::spawn_blocking(move || state.attester.token(&state.audience, &nonces))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(AttestationResponse {
        public_key: STANDARD.encode(public_key),
        token,
    }))
}

async fn query(State(state): State<Arc<AppState>>, body: Bytes) -> Result<Vec<u8>, StatusCode> {
    let (plaintext, reply_key) =
        open_request(&state.key, &body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let block_size = state.block_size;
    // An ORAM access is milliseconds of CPU and storage I/O behind a lock; keep it off the async workers.
    let result = tokio::task::spawn_blocking(move || state.serve(&plaintext))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    reply_key
        .seal(&encode_reply(result.as_deref(), block_size))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// The routes: `GET /attestation` and `POST /query`.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/attestation", get(attestation))
        .route("/query", post(query))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use attest::Simulated;
    use oram::{CircuitOram, Metrics, Op};
    use protocol::encode_request;

    use super::*;

    const BLOCK: usize = 16;

    fn state() -> AppState {
        let store = CircuitOram::in_memory(64, BLOCK).unwrap();
        let attester = Simulated::new("sha256:1", "GCP_INTEL_TDX").unwrap();
        AppState::new(Box::new(store), BLOCK, Box::new(attester), "aud")
    }

    fn storage_cost(state: &AppState, plaintext: &[u8]) -> (Option<Vec<u8>>, Metrics) {
        let before = state.store.lock().unwrap().metrics();
        let reply = state.serve(plaintext);
        let after = state.store.lock().unwrap().metrics();
        let delta = Metrics {
            accesses: after.accesses - before.accesses,
            rows_read: after.rows_read - before.rows_read,
            rows_written: after.rows_written - before.rows_written,
            bytes_read: after.bytes_read - before.bytes_read,
            bytes_written: after.bytes_written - before.bytes_written,
            ..Metrics::default()
        };
        (reply, delta)
    }

    #[test]
    fn refused_queries_leave_the_same_storage_trace_as_valid_ones() {
        let state = state();
        let (reply, valid) = storage_cost(&state, &encode_request(3, &Op::Read, BLOCK).unwrap());
        assert!(reply.is_some());
        assert_eq!(valid.accesses, 1);
        let (reply, out_of_range) =
            storage_cost(&state, &encode_request(64, &Op::Read, BLOCK).unwrap());
        assert_eq!(reply, None);
        assert_eq!(out_of_range, valid);
        let (reply, malformed) = storage_cost(&state, &[7; 3]);
        assert_eq!(reply, None);
        assert_eq!(malformed, valid);
    }

    #[test]
    fn a_read_ignores_the_block_it_carries() {
        let state = state();
        let write = encode_request(3, &Op::Write(vec![5; BLOCK]), BLOCK).unwrap();
        assert_eq!(state.serve(&write), Some(vec![0; BLOCK]));
        let mut read = write;
        read[0] = 0;
        read[9..].fill(7);
        assert_eq!(state.serve(&read), Some(vec![5; BLOCK]));
        assert_eq!(state.serve(&read), Some(vec![5; BLOCK]));
    }

    #[test]
    fn a_lock_poisoned_by_a_panic_refuses_later_queries() {
        let state = std::sync::Arc::new(state());
        let poisoner = std::sync::Arc::clone(&state);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.store.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert_eq!(
            state.serve(&encode_request(3, &Op::Read, BLOCK).unwrap()),
            None
        );
    }
}
