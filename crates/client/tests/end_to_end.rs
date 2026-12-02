//! The client against the real server, and against hostile servers that try to get a query sent to a key or image
//! the policy does not trust. Every refusal must happen before any query reaches the server.
#![expect(clippy::unwrap_used, reason = "tests: a panic is a failure")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use attest::{AttestError, Attester, GOOGLE_ISSUER, Policy, Simulated, key_hash};
use axum::extract::{Query, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use client::{ClientError, Session};
use oram::{CircuitOram, Op};
use protocol::{AttestationResponse, ProtocolError, ServerKey};
use server::{AppState, router};

const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const AUDIENCE: &str = "oblivtee-client";
const BLOCK: usize = 32;

static ATTESTER: LazyLock<Arc<Simulated>> =
    LazyLock::new(|| Arc::new(Simulated::new(DIGEST, "GCP_INTEL_TDX").unwrap()));

fn policy() -> Policy {
    Policy {
        root_der: ATTESTER.root_der().to_vec(),
        issuer: GOOGLE_ISSUER.to_owned(),
        audience: AUDIENCE.to_owned(),
        hardware: vec!["GCP_INTEL_TDX".to_owned()],
        image_digests: vec![DIGEST.to_owned()],
        require_stable: true,
        clock_skew: Duration::from_secs(60),
    }
}

struct Shared(Arc<Simulated>);

impl Attester for Shared {
    fn token(&self, audience: &str, nonces: &[String]) -> Result<String, AttestError> {
        self.0.token(audience, nonces)
    }
}

/// Serves `app` on a free local port and counts the requests that reach `/query`.
fn spawn(app: Router) -> (String, Arc<AtomicUsize>) {
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&queries);
    let app = app.layer(middleware::from_fn(move |request: Request, next: Next| {
        let counter = Arc::clone(&counter);
        async move {
            if request.uri().path() == "/query" {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            let response: Response = next.run(request).await;
            response
        }
    }));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        runtime.block_on(async {
            axum::serve(listener, app).await.unwrap();
        });
    });
    (format!("http://{address}"), queries)
}

fn honest_server() -> (String, Arc<AtomicUsize>) {
    let store = CircuitOram::in_memory(64, BLOCK).unwrap();
    let state = AppState::new(
        Box::new(store),
        BLOCK,
        Box::new(Shared(Arc::clone(&ATTESTER))),
        AUDIENCE,
    );
    spawn(router(Arc::new(state)))
}

#[derive(serde::Deserialize)]
struct NonceQuery {
    nonce: String,
}

/// A server whose attestation endpoint is `respond(client nonce)`.
fn hostile_server(respond: fn(&str) -> AttestationResponse) -> (String, Arc<AtomicUsize>) {
    let app = Router::new()
        .route(
            "/attestation",
            get(move |Query(q): Query<NonceQuery>| async move { Json(respond(&q.nonce)) }),
        )
        .route("/query", axum::routing::post(|| async { Vec::<u8>::new() }));
    spawn(app)
}

fn token_for(attester: &Simulated, nonce: &str, key: &[u8]) -> String {
    attester
        .token(AUDIENCE, &[nonce.to_owned(), hex::encode(key_hash(key))])
        .unwrap()
}

#[test]
fn an_honest_server_is_verified_then_queried_end_to_end() {
    let (url, queries) = honest_server();
    let session = Session::connect(&url, &policy(), BLOCK).unwrap();
    assert_eq!(
        session.claims().claims.submods.container.image_digest,
        DIGEST
    );
    assert_eq!(
        session.access(9, &Op::Write(vec![5; BLOCK])).unwrap(),
        vec![0; BLOCK]
    );
    assert_eq!(session.access(9, &Op::Read).unwrap(), vec![5; BLOCK]);
    assert!(matches!(
        session.access(64, &Op::Read),
        Err(ClientError::Protocol(ProtocolError::Refused))
    ));
    assert_eq!(queries.load(Ordering::SeqCst), 3);
}

fn refused(server: (String, Arc<AtomicUsize>)) -> AttestError {
    let (url, queries) = server;
    let error = Session::connect(&url, &policy(), BLOCK).unwrap_err();
    assert_eq!(
        queries.load(Ordering::SeqCst),
        0,
        "a query reached the server before verification"
    );
    match error {
        ClientError::Attestation(reason) => reason,
        other => panic!("expected an attestation refusal, got {other:?}"),
    }
}

#[test]
fn a_server_presenting_a_key_other_than_the_attested_one_is_refused() {
    let server = hostile_server(|nonce| {
        let attested = ServerKey::generate().public_key();
        let presented = ServerKey::generate().public_key();
        AttestationResponse {
            public_key: STANDARD.encode(presented),
            token: token_for(&ATTESTER, nonce, &attested),
        }
    });
    assert_eq!(refused(server), AttestError::KeyBinding);
}

#[test]
fn a_replayed_token_is_refused() {
    let server = hostile_server(|_| {
        let key = ServerKey::generate().public_key();
        let stale = hex::encode([3u8; 32]);
        AttestationResponse {
            public_key: STANDARD.encode(&key),
            token: token_for(&ATTESTER, &stale, &key),
        }
    });
    assert_eq!(refused(server), AttestError::Nonce);
}

#[test]
fn a_server_attested_under_another_root_is_refused() {
    let server = hostile_server(|nonce| {
        static IMPOSTOR: LazyLock<Simulated> =
            LazyLock::new(|| Simulated::new(DIGEST, "GCP_INTEL_TDX").unwrap());
        let key = ServerKey::generate().public_key();
        AttestationResponse {
            public_key: STANDARD.encode(&key),
            token: token_for(&IMPOSTOR, nonce, &key),
        }
    });
    assert_eq!(refused(server), AttestError::UntrustedRoot);
}
