//! Verifying a Confidential Space PKI token: the `x5c` chain up to a pinned root, the RS256 signature, then every
//! claim the policy fixes, then the nonce and key binding. Each check that fails is reported by name.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use rsa::PublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use serde::Deserialize;
use sha2::Sha256;
use x509_cert::Certificate;
use x509_cert::ext::pkix::BasicConstraints;

use crate::binding::Binding;
use crate::claims::Claims;
use crate::error::AttestError;

/// sha256WithRSAEncryption.
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

/// What a token must say to be accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The DER of the one trusted root certificate.
    pub root_der: Vec<u8>,
    /// The required issuer.
    pub issuer: String,
    /// The required audience.
    pub audience: String,
    /// Accepted `hwmodel` values.
    pub hardware: Vec<String>,
    /// Accepted workload image digests (`sha256:...`).
    pub image_digests: Vec<String>,
    /// Whether the Confidential Space image must be marked `STABLE`.
    pub require_stable: bool,
    /// Clock skew tolerated on the token's and certificates' times.
    pub clock_skew: Duration,
}

/// A token that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClaims {
    /// Its claims.
    pub claims: Claims,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    x5c: Vec<String>,
}

fn decode_url(part: &str, what: &str) -> Result<Vec<u8>, AttestError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|e| AttestError::Malformed(format!("{what}: {e}")))
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn rsa_key(cert: &Certificate) -> Result<VerifyingKey<Sha256>, AttestError> {
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| AttestError::Chain("key"))?;
    let key = PublicKey::from_public_key_der(&spki).map_err(|_| AttestError::Chain("key"))?;
    Ok(VerifyingKey::new(key))
}

fn rsa_verify(key: &VerifyingKey<Sha256>, message: &[u8], signature: &[u8]) -> bool {
    Signature::try_from(signature).is_ok_and(|sig| key.verify(message, &sig).is_ok())
}

/// Checks that `signer` issued `cert`: names match, sha256WithRSA, and the signature verifies.
fn issued_by(
    cert: &Certificate,
    signer: &Certificate,
    link: &'static str,
) -> Result<(), AttestError> {
    if cert.tbs_certificate().issuer() != signer.tbs_certificate().subject()
        || cert.signature_algorithm().oid != SHA256_WITH_RSA
    {
        return Err(AttestError::Chain(link));
    }
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|_| AttestError::Chain(link))?;
    let signature = cert
        .signature()
        .as_bytes()
        .ok_or(AttestError::Chain(link))?;
    if rsa_verify(&rsa_key(signer)?, &tbs, signature) {
        Ok(())
    } else {
        Err(AttestError::Chain(link))
    }
}

fn is_ca(cert: &Certificate) -> bool {
    matches!(cert.tbs_certificate().get_extension::<BasicConstraints>(), Ok(Some((_, bc))) if bc.ca)
}

fn valid_at(
    cert: &Certificate,
    now: SystemTime,
    skew: Duration,
    which: &'static str,
) -> Result<(), AttestError> {
    let validity = cert.tbs_certificate().validity();
    let not_before = validity.not_before.to_system_time();
    let not_after = validity.not_after.to_system_time();
    if now + skew < not_before || now > not_after + skew {
        return Err(AttestError::CertificateTime(which));
    }
    Ok(())
}

fn require(claim: &'static str, ok: bool, found: impl Into<String>) -> Result<(), AttestError> {
    if ok {
        Ok(())
    } else {
        Err(AttestError::Claim {
            claim,
            found: found.into(),
        })
    }
}

/// Checks the token's times and every claim the policy fixes.
fn check_claims(claims: &Claims, policy: &Policy, now: SystemTime) -> Result<(), AttestError> {
    let (now_s, skew) = (seconds(now), policy.clock_skew.as_secs());
    if claims.nbf > now_s + skew || now_s >= claims.exp + skew {
        return Err(AttestError::TokenTime);
    }
    require("iss", claims.iss == policy.issuer, &claims.iss)?;
    require("aud", claims.aud == policy.audience, &claims.aud)?;
    require(
        "swname",
        claims.swname == "CONFIDENTIAL_SPACE",
        &claims.swname,
    )?;
    require(
        "dbgstat",
        claims.dbgstat == "disabled-since-boot",
        &claims.dbgstat,
    )?;
    require("secboot", claims.secboot, claims.secboot.to_string())?;
    require(
        "hwmodel",
        policy.hardware.contains(&claims.hwmodel),
        &claims.hwmodel,
    )?;
    let support = &claims.submods.confidential_space.support_attributes;
    require(
        "support_attributes",
        !policy.require_stable || support.iter().any(|a| a == "STABLE"),
        support.join(","),
    )?;
    if claims.hwmodel == "GCP_INTEL_TDX" {
        let status = claims
            .tdx
            .as_ref()
            .map_or("missing", |tdx| tdx.gcp_attester_tcb_status.as_str());
        require("tdx.gcp_attester_tcb_status", status == "UpToDate", status)?;
    }
    let digest = &claims.submods.container.image_digest;
    require(
        "image_digest",
        policy.image_digests.contains(digest),
        digest,
    )?;
    Ok(())
}

/// Verifies `token` against `policy` at time `now`, expecting it to carry `binding`.
///
/// # Errors
/// The first failed check, named by its [`AttestError`] variant.
pub fn verify(
    token: &str,
    policy: &Policy,
    binding: &Binding,
    now: SystemTime,
) -> Result<VerifiedClaims, AttestError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AttestError::Malformed("expected three sections".into()));
    };
    let header: Header = serde_json::from_slice(&decode_url(header_b64, "header")?)
        .map_err(|e| AttestError::Malformed(format!("header: {e}")))?;
    if header.alg != "RS256" {
        return Err(AttestError::Algorithm(header.alg));
    }

    let ders: Vec<Vec<u8>> = header
        .x5c
        .iter()
        .map(|c| {
            STANDARD
                .decode(c)
                .map_err(|e| AttestError::Malformed(format!("x5c: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let [leaf_der, intermediate_der, root_der] = ders.as_slice() else {
        return Err(AttestError::ChainLength(ders.len()));
    };
    if *root_der != policy.root_der {
        return Err(AttestError::UntrustedRoot);
    }
    let parse =
        |der: &[u8], which| Certificate::from_der(der).map_err(|_| AttestError::Chain(which));
    let (leaf, intermediate, root) = (
        parse(leaf_der, "leaf")?,
        parse(intermediate_der, "intermediate")?,
        parse(root_der, "root")?,
    );
    if !is_ca(&intermediate) || !is_ca(&root) {
        return Err(AttestError::Chain("CA constraints"));
    }
    issued_by(&intermediate, &root, "intermediate")?;
    issued_by(&leaf, &intermediate, "leaf")?;
    for (cert, which) in [
        (&leaf, "leaf"),
        (&intermediate, "intermediate"),
        (&root, "root"),
    ] {
        valid_at(cert, now, policy.clock_skew, which)?;
    }

    let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
    if !rsa_verify(
        &rsa_key(&leaf)?,
        signing_input.as_bytes(),
        &decode_url(signature_b64, "signature")?,
    ) {
        return Err(AttestError::Signature);
    }

    let claims: Claims = serde_json::from_slice(&decode_url(payload_b64, "payload")?)
        .map_err(|e| AttestError::Malformed(format!("claims: {e}")))?;
    check_claims(&claims, policy, now)?;

    let [client_nonce, key_hash] = binding.nonces();
    if !claims.eat_nonce.contains(&client_nonce) {
        return Err(AttestError::Nonce);
    }
    if !claims.eat_nonce.contains(&key_hash) {
        return Err(AttestError::KeyBinding);
    }
    Ok(VerifiedClaims { claims })
}
