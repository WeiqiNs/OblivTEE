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
    let [leaf, _, root] = HONEST.chain().clone();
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
fn every_policy_claim_is_enforced() {
    let cases: Vec<(ClaimOverrides, &'static str)> = vec![
        (
            ClaimOverrides {
                tdx_tcb_status: Some("OutOfDate".into()),
                ..Default::default()
            },
            "tdx.gcp_attester_tcb_status",
        ),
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

/// A token Google Cloud Attestation issued to the real server in an Intel TDX Confidential Space VM, verified
/// against Google's real root at the time it was issued; a single changed byte must break it.
#[test]
fn a_real_confidential_space_token_verifies_and_a_tampered_copy_does_not() {
    let response: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/real-tdx-attestation.json")).unwrap();
    let token = response["token"].as_str().unwrap();
    let key = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(response["public_key"].as_str().unwrap())
            .unwrap()
    };
    let payload: serde_json::Value = {
        use base64::Engine;
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .unwrap(),
        )
        .unwrap()
    };
    let nonce: [u8; 32] = hex::decode(payload["eat_nonce"][0].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let issued = UNIX_EPOCH + Duration::from_secs(payload["iat"].as_u64().unwrap() + 60);
    let real_policy = Policy {
        root_der: include_bytes!("fixtures/google-confidential-space-root.der").to_vec(),
        image_digests: vec![
            payload["submods"]["container"]["image_digest"]
                .as_str()
                .unwrap()
                .to_owned(),
        ],
        ..policy(&[])
    };
    let binding = Binding::new(nonce, &key);
    let verified = verify(token, &real_policy, &binding, issued).unwrap();
    assert_eq!(verified.claims.hwmodel, TDX);
    assert_eq!(
        verified.claims.tdx.unwrap().gcp_attester_tcb_status,
        "UpToDate"
    );
    // Flip one character in the middle of the payload: the token still parses, and only the RS256 signature can
    // refuse it.
    let mut tampered = token.to_owned();
    let mut sections = token.split('.');
    let header_len = sections.next().unwrap().len();
    let flip = header_len + 1 + sections.next().unwrap().len() / 2;
    let replacement = if &tampered[flip..=flip] == "A" {
        "B"
    } else {
        "A"
    };
    tampered.replace_range(flip..=flip, replacement);
    assert_eq!(
        verify(&tampered, &real_policy, &binding, issued),
        Err(AttestError::Signature)
    );
    assert_eq!(
        verify(
            token,
            &real_policy,
            &binding,
            issued + Duration::from_hours(2)
        ),
        Err(AttestError::TokenTime)
    );
}

fn validity(der: &[u8]) -> (SystemTime, SystemTime) {
    use der::Decode;
    let cert = x509_cert::Certificate::from_der(der).unwrap();
    let validity = cert.tbs_certificate().validity();
    (
        validity.not_before.to_system_time(),
        validity.not_after.to_system_time(),
    )
}

/// Signs a token whose own window starts 30 s before `at`, so only the certificates' window can refuse it at `at`.
fn token_valid_at(attester: &Simulated, at: SystemTime) -> String {
    let mut claims = serde_json::to_value(attester.claims(AUDIENCE, &binding().nonces())).unwrap();
    let issued = at.duration_since(UNIX_EPOCH).unwrap().as_secs() - 30;
    claims["iat"] = issued.into();
    claims["nbf"] = issued.into();
    claims["exp"] = (issued + 3600).into();
    attester.sign_raw(&Simulated::header_with(attester.chain()), &claims)
}

#[test]
fn certificate_validity_is_enforced_exactly_at_the_skew_boundary() {
    let attester = Simulated::new(DIGEST, TDX).unwrap();
    let windows: Vec<_> = attester.chain().iter().map(|der| validity(der)).collect();
    let not_before = windows.iter().map(|w| w.0).max().unwrap();
    let not_after = windows.iter().map(|w| w.1).min().unwrap();
    let skew = policy(attester.root_der()).clock_skew;
    let second = Duration::from_secs(1);
    for (at, accepted) in [
        (not_before - skew, true),
        (not_before - skew - second, false),
        (not_after + skew, true),
        (not_after + skew + second, false),
    ] {
        let result = verify(
            &token_valid_at(&attester, at),
            &policy(attester.root_der()),
            &binding(),
            at,
        );
        if accepted {
            assert!(result.is_ok(), "{at:?}: {result:?}");
        } else {
            assert!(
                matches!(result, Err(AttestError::CertificateTime(_))),
                "{at:?}: {result:?}"
            );
        }
    }
}

#[test]
fn token_times_are_enforced_exactly_at_the_skew_boundary() {
    let skew = policy(HONEST.root_der()).clock_skew.as_secs();
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = |nbf: u64, exp: u64| {
        let mut claims =
            serde_json::to_value(HONEST.claims(AUDIENCE, &binding().nonces())).unwrap();
        claims["iat"] = nbf.into();
        claims["nbf"] = nbf.into();
        claims["exp"] = exp.into();
        HONEST.sign_raw(&Simulated::header_with(HONEST.chain()), &claims)
    };
    let at = UNIX_EPOCH + Duration::from_secs(now_s);
    let check_at = |t: &str| verify(t, &policy(HONEST.root_der()), &binding(), at);
    assert!(check_at(&token(now_s + skew, now_s + 3600)).is_ok());
    assert_eq!(
        check_at(&token(now_s + skew + 1, now_s + 3600)),
        Err(AttestError::TokenTime)
    );
    assert!(check_at(&token(now_s - 3600, now_s - skew + 1)).is_ok());
    assert_eq!(
        check_at(&token(now_s - 3600, now_s - skew)),
        Err(AttestError::TokenTime)
    );
}

#[test]
fn an_attackers_leaf_under_the_honest_intermediate_is_refused() {
    // OTHER's leaf names the same intermediate subject, so only the leaf signature check can refuse it; the token
    // is signed with OTHER's leaf key, so the JWT signature itself is valid.
    let [_, intermediate, root] = HONEST.chain().clone();
    let [attacker_leaf, _, _] = OTHER.chain().clone();
    let claims = serde_json::to_value(OTHER.claims(AUDIENCE, &binding().nonces())).unwrap();
    let token = OTHER.sign_raw(
        &Simulated::header_with(&[attacker_leaf, intermediate, root]),
        &claims,
    );
    assert_eq!(check(&token), Err(AttestError::Chain("leaf")));
}

#[test]
fn a_tdx_token_without_its_tcb_status_is_refused() {
    let mut claims = serde_json::to_value(HONEST.claims(AUDIENCE, &binding().nonces())).unwrap();
    claims.as_object_mut().unwrap().remove("tdx");
    let token = HONEST.sign_raw(&Simulated::header_with(HONEST.chain()), &claims);
    assert!(claim("tdx.gcp_attester_tcb_status")(
        &check(&token).unwrap_err()
    ));
}

#[test]
fn a_single_string_nonce_cannot_satisfy_both_bindings() {
    let mut claims = serde_json::to_value(HONEST.claims(AUDIENCE, &binding().nonces())).unwrap();
    claims["eat_nonce"] = binding().nonces()[0].clone().into();
    let token = HONEST.sign_raw(&Simulated::header_with(HONEST.chain()), &claims);
    assert_eq!(check(&token), Err(AttestError::KeyBinding));
}
