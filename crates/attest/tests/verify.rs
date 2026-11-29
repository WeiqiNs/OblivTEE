//! The verifier against honest and hostile tokens. Each refusal must name the check that failed.
#![expect(clippy::unwrap_used, reason = "tests: a panic is a failure")]

use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use attest::{
    AttestError, Attester, Binding, ClaimOverrides, GOOGLE_ISSUER, Policy, Simulated, verify,
};

const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const AUDIENCE: &str = "oblivtee-client";
const TDX: &str = "GCP_INTEL_TDX";

static HONEST: LazyLock<Simulated> = LazyLock::new(|| Simulated::new(DIGEST, TDX).unwrap());
static OTHER: LazyLock<Simulated> = LazyLock::new(|| Simulated::new(DIGEST, TDX).unwrap());

fn policy(root: &[u8]) -> Policy {
    Policy {
        root_der: root.to_vec(),
        issuer: GOOGLE_ISSUER.to_owned(),
        audience: AUDIENCE.to_owned(),
        hardware: vec![TDX.to_owned()],
        image_digests: vec![DIGEST.to_owned()],
        require_stable: true,
        clock_skew: Duration::from_secs(60),
    }
}

fn binding() -> Binding {
    Binding::new([7; 32], b"server public key")
}

fn token_from(attester: &Simulated, binding: &Binding) -> String {
    attester.token(AUDIENCE, &binding.nonces()).unwrap()
}

fn check(token: &str) -> Result<attest::VerifiedClaims, AttestError> {
    verify(
        token,
        &policy(HONEST.root_der()),
        &binding(),
        SystemTime::now(),
    )
}

fn with(overrides: ClaimOverrides) -> Result<attest::VerifiedClaims, AttestError> {
    let attester = Simulated::new(DIGEST, TDX)
        .unwrap()
        .with_overrides(overrides);
    verify(
        &token_from(&attester, &binding()),
        &policy(attester.root_der()),
        &binding(),
        SystemTime::now(),
    )
}

fn claim(name: &'static str) -> impl Fn(&AttestError) -> bool {
    move |e| matches!(e, AttestError::Claim { claim, .. } if *claim == name)
}

#[test]
fn an_honest_token_is_accepted_with_its_claims() {
    let verified = check(&token_from(&HONEST, &binding())).unwrap();
    assert_eq!(verified.claims.submods.container.image_digest, DIGEST);
    assert_eq!(verified.claims.hwmodel, TDX);
}

#[test]
fn tampered_or_forged_signatures_are_refused() {
    let token = token_from(&HONEST, &binding());
    let claims = serde_json::to_value(HONEST.claims(AUDIENCE, &binding().nonces())).unwrap();
    let mut tampered = claims.clone();
    tampered["submods"]["container"]["image_digest"] = "sha256:evil".into();
    let header = token.split('.').next().unwrap();
    let swapped_payload = format!(
        "{header}.{}.{}",
        base64_url(&tampered.to_string()),
        token.rsplit('.').next().unwrap()
    );
    assert_eq!(check(&swapped_payload), Err(AttestError::Signature));
    let forged = OTHER.sign_raw(&Simulated::header_with(HONEST.chain()), &claims);
    assert_eq!(check(&forged), Err(AttestError::Signature));
}

fn base64_url(text: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

#[test]
fn chains_that_do_not_lead_to_the_pinned_root_are_refused() {
    let claims = serde_json::to_value(HONEST.claims(AUDIENCE, &binding().nonces())).unwrap();
    assert_eq!(
        verify(
            &token_from(&HONEST, &binding()),
            &policy(OTHER.root_der()),
            &binding(),
            SystemTime::now()
        ),
        Err(AttestError::UntrustedRoot)
    );
    let [leaf, intermediate, root] = HONEST.chain().clone();
    let short = HONEST.sign_raw(
        &Simulated::header_with(&[leaf.clone(), root.clone()]),
        &claims,
    );
    assert_eq!(check(&short), Err(AttestError::ChainLength(2)));
    let [_, other_intermediate, _] = OTHER.chain().clone();
    let mixed = HONEST.sign_raw(
        &Simulated::header_with(&[leaf.clone(), other_intermediate, root.clone()]),
        &claims,
    );
    assert!(matches!(check(&mixed), Err(AttestError::Chain(_))));
    let leaf_as_ca = HONEST.sign_raw(
        &Simulated::header_with(&[leaf.clone(), leaf, root]),
        &claims,
    );
    assert_eq!(
        check(&leaf_as_ca),
        Err(AttestError::Chain("CA constraints"))
    );
    let _ = intermediate;
}

#[test]
fn only_rs256_is_accepted() {
    let claims = serde_json::to_value(HONEST.claims(AUDIENCE, &binding().nonces())).unwrap();
    for alg in ["none", "HS256", "RS512"] {
        let mut header = Simulated::header_with(HONEST.chain());
        header["alg"] = alg.into();
        assert_eq!(
            check(&HONEST.sign_raw(&header, &claims)),
            Err(AttestError::Algorithm(alg.to_owned()))
        );
    }
    assert!(matches!(
        check("not-a-token"),
        Err(AttestError::Malformed(_))
    ));
}

#[test]
fn expired_and_future_tokens_and_certificates_are_refused() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expired = ClaimOverrides {
        issued_at: Some(now - 2 * 3600),
        ..ClaimOverrides::default()
    };
    assert_eq!(with(expired), Err(AttestError::TokenTime));
    let future = ClaimOverrides {
        issued_at: Some(now + 3600),
        ..ClaimOverrides::default()
    };
    assert_eq!(with(future), Err(AttestError::TokenTime));
    let much_later = SystemTime::now() + Duration::from_hours(2 * 365 * 24);
    assert_eq!(
        verify(
            &token_from(&HONEST, &binding()),
            &policy(HONEST.root_der()),
            &binding(),
            much_later
        ),
        Err(AttestError::CertificateTime("leaf"))
    );
}

#[test]
fn every_policy_claim_is_enforced() {
    let cases: Vec<(ClaimOverrides, &'static str)> = vec![
        (
            ClaimOverrides {
                issuer: Some("https://evil.example".into()),
                ..Default::default()
            },
            "iss",
        ),
        (
            ClaimOverrides {
                dbgstat: Some("enabled".into()),
                ..Default::default()
            },
            "dbgstat",
        ),
        (
            ClaimOverrides {
                hwmodel: Some("GCP_AMD_SEV".into()),
                ..Default::default()
            },
            "hwmodel",
        ),
        (
            ClaimOverrides {
                swname: Some("GCE".into()),
                ..Default::default()
            },
            "swname",
        ),
        (
            ClaimOverrides {
                secboot: Some(false),
                ..Default::default()
            },
            "secboot",
        ),
        (
            ClaimOverrides {
                support_attributes: Some(vec!["EXPERIMENTAL".into()]),
                ..Default::default()
            },
            "support_attributes",
        ),
    ];
    for (overrides, name) in cases {
        let refused = with(overrides).unwrap_err();
        assert!(claim(name)(&refused), "{name}: {refused:?}");
    }
    let wrong_audience = HONEST.token("someone-else", &binding().nonces()).unwrap();
    assert!(claim("aud")(&check(&wrong_audience).unwrap_err()));
    let other_image = Simulated::new("sha256:2222", TDX).unwrap();
    let refused = verify(
        &token_from(&other_image, &binding()),
        &policy(other_image.root_der()),
        &binding(),
        SystemTime::now(),
    );
    assert!(claim("image_digest")(&refused.unwrap_err()));
}

#[test]
fn stale_nonces_and_unbound_keys_are_refused() {
    let replayed = token_from(&HONEST, &Binding::new([9; 32], b"server public key"));
    assert_eq!(check(&replayed), Err(AttestError::Nonce));
    let other_key = token_from(&HONEST, &Binding::new([7; 32], b"attacker key"));
    assert_eq!(check(&other_key), Err(AttestError::KeyBinding));
}
