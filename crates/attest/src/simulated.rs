//! A simulated attester for local development and tests. It issues tokens in exactly the Confidential Space PKI
//! format (an RS256 JWT whose `x5c` header carries leaf, intermediate and root certificates) under its own test root,
//! so the same verifier code runs against simulated and real tokens. It proves nothing about hardware.

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use der::Encode;
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use sha2::Sha256;
use x509_cert::Certificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

use crate::claims::{Claims, ConfidentialSpace, Container, Nonces, Submods, Tdx};
use crate::error::AttestError;
use crate::{Attester, GOOGLE_ISSUER};

/// How long simulated certificates are valid.
const YEAR: Duration = Duration::from_hours(365 * 24);

/// Claims a test can change from the defaults (a production-looking Confidential Space token).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimOverrides {
    /// `hwmodel`.
    pub hwmodel: Option<String>,
    /// `dbgstat`.
    pub dbgstat: Option<String>,
    /// `swname`.
    pub swname: Option<String>,
    /// `secboot`.
    pub secboot: Option<bool>,
    /// `submods.confidential_space.support_attributes`.
    pub support_attributes: Option<Vec<String>>,
    /// `iss`.
    pub issuer: Option<String>,
    /// `tdx.gcp_attester_tcb_status` on TDX tokens (default `UpToDate`).
    pub tdx_tcb_status: Option<String>,
}

struct Profile {
    issuer: Name,
    subject: Name,
    ca: bool,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let constraints = BasicConstraints {
            ca: self.ca,
            path_len_constraint: None,
        };
        Ok(vec![constraints.to_extension(tbs.subject(), &[])?])
    }
}

fn attester_error(context: &str, error: impl std::fmt::Display) -> AttestError {
    AttestError::Attester(format!("{context}: {error}"))
}

fn new_key() -> Result<PrivateKey, AttestError> {
    let mut rng: rand::rngs::StdRng = rand::make_rng();
    PrivateKey::new(&mut rng, 2048).map_err(|e| attester_error("generating a key", e))
}

fn certificate(
    subject: &str,
    issuer: &str,
    ca: bool,
    key: &PrivateKey,
    signer: &PrivateKey,
    serial: u8,
    validity: Validity,
) -> Result<Certificate, AttestError> {
    let name = |n: &str| Name::from_str(n).map_err(|e| attester_error("name", e));
    let profile = Profile {
        issuer: name(issuer)?,
        subject: name(subject)?,
        ca,
    };
    let spki = SubjectPublicKeyInfoOwned::from_key(&key.to_public_key())
        .map_err(|e| attester_error("spki", e))?;
    let serial = SerialNumber::new(&[serial]).map_err(|e| attester_error("serial", e))?;
    let builder = CertificateBuilder::new(profile, serial, validity, spki)
        .map_err(|e| attester_error("certificate", e))?;
    builder
        .build::<_, rsa::pkcs1v15::Signature>(&SigningKey::<Sha256>::new(signer.clone()))
        .map_err(|e| attester_error("signing", e))
}

/// Issues Confidential Space-format tokens under its own test root.
pub struct Simulated {
    chain: [Vec<u8>; 3],
    leaf_key: SigningKey<Sha256>,
    image_digest: String,
    hwmodel: String,
    overrides: ClaimOverrides,
}

impl std::fmt::Debug for Simulated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Simulated")
            .field("image_digest", &self.image_digest)
            .finish_non_exhaustive()
    }
}

impl Simulated {
    /// A fresh test root, intermediate and leaf (RSA-2048), attesting `image_digest` on `hwmodel`.
    ///
    /// # Errors
    /// Key generation or certificate encoding failures.
    pub fn new(image_digest: &str, hwmodel: &str) -> Result<Self, AttestError> {
        let (root_key, intermediate_key, leaf_key) = (new_key()?, new_key()?, new_key()?);
        let validity = Validity::from_now(YEAR).map_err(|e| attester_error("validity", e))?;
        let root = certificate(
            "CN=OblivTEE Test Root",
            "CN=OblivTEE Test Root",
            true,
            &root_key,
            &root_key,
            1,
            validity,
        )?;
        let intermediate = certificate(
            "CN=OblivTEE Test Intermediate",
            "CN=OblivTEE Test Root",
            true,
            &intermediate_key,
            &root_key,
            2,
            validity,
        )?;
        let leaf = certificate(
            "CN=OblivTEE Test Signer",
            "CN=OblivTEE Test Intermediate",
            false,
            &leaf_key,
            &intermediate_key,
            3,
            validity,
        )?;
        let der = |c: &Certificate| {
            c.to_der()
                .map_err(|e| attester_error("encoding a certificate", e))
        };
        Ok(Self {
            chain: [der(&leaf)?, der(&intermediate)?, der(&root)?],
            leaf_key: SigningKey::new(leaf_key),
            image_digest: image_digest.to_owned(),
            hwmodel: hwmodel.to_owned(),
            overrides: ClaimOverrides::default(),
        })
    }

    /// The DER of this attester's root: the one to pin in a test [`crate::Policy`].
    #[must_use]
    pub fn root_der(&self) -> &[u8] {
        &self.chain[2]
    }

    /// The DER of the leaf, intermediate and root certificates.
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>; 3] {
        &self.chain
    }

    /// This attester with some claims changed.
    #[must_use]
    pub fn with_overrides(mut self, overrides: ClaimOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// Signs arbitrary header and claims JSON with the leaf key: for tests of malformed or hostile tokens.
    #[doc(hidden)]
    #[must_use]
    pub fn sign_raw(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.leaf_key.sign(input.as_bytes()).to_vec();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// The header this attester puts on its tokens, with `x5c` set to `chain`.
    #[doc(hidden)]
    #[must_use]
    pub fn header_with(chain: &[Vec<u8>]) -> serde_json::Value {
        serde_json::json!({ "alg": "RS256", "typ": "JWT", "x5c": chain.iter().map(|c| STANDARD.encode(c)).collect::<Vec<_>>() })
    }

    /// The claims a token for `audience` and `nonces` carries.
    #[must_use]
    pub fn claims(&self, audience: &str, nonces: &[String]) -> Claims {
        let o = &self.overrides;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let issued = now;
        let hwmodel = o.hwmodel.clone().unwrap_or_else(|| self.hwmodel.clone());
        let tdx = (hwmodel == "GCP_INTEL_TDX").then(|| Tdx {
            gcp_attester_tcb_status: o
                .tdx_tcb_status
                .clone()
                .unwrap_or_else(|| "UpToDate".to_owned()),
            gcp_attester_tcb_date: "2025-05-14T00:00:00Z".to_owned(),
            tcb_evaluation_data_number: 19,
        });
        Claims {
            iss: o.issuer.clone().unwrap_or_else(|| GOOGLE_ISSUER.to_owned()),
            aud: audience.to_owned(),
            exp: issued + 3600,
            nbf: issued,
            iat: issued,
            eat_nonce: Nonces::Many(nonces.to_vec()),
            hwmodel,
            swname: o
                .swname
                .clone()
                .unwrap_or_else(|| "CONFIDENTIAL_SPACE".to_owned()),
            dbgstat: o
                .dbgstat
                .clone()
                .unwrap_or_else(|| "disabled-since-boot".to_owned()),
            secboot: o.secboot.unwrap_or(true),
            submods: Submods {
                container: Container {
                    image_digest: self.image_digest.clone(),
                    image_reference: "localhost/oblivtee-server".to_owned(),
                },
                confidential_space: ConfidentialSpace {
                    support_attributes: o.support_attributes.clone().unwrap_or_else(|| {
                        vec![
                            "LATEST".to_owned(),
                            "STABLE".to_owned(),
                            "USABLE".to_owned(),
                        ]
                    }),
                },
            },
            tdx,
        }
    }
}

impl Attester for Simulated {
    fn token(&self, audience: &str, nonces: &[String]) -> Result<String, AttestError> {
        let claims = serde_json::to_value(self.claims(audience, nonces))
            .map_err(|e| attester_error("claims", e))?;
        Ok(self.sign_raw(&Self::header_with(&self.chain), &claims))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use x509_cert::time::Time;

    use super::*;
    use crate::{Binding, Policy, verify};

    const HOUR: Duration = Duration::from_hours(1);

    /// The fields of one hand-built certificate that a case varies.
    #[derive(Clone, Copy)]
    struct Cert {
        issuer: &'static str,
        ca: bool,
        lifetime: Duration,
    }

    const ROOT: Cert = Cert {
        issuer: "CN=Root",
        ca: true,
        lifetime: YEAR,
    };
    const INTERMEDIATE: Cert = Cert {
        issuer: "CN=Root",
        ca: true,
        lifetime: YEAR,
    };
    const LEAF: Cert = Cert {
        issuer: "CN=Intermediate",
        ca: false,
        lifetime: YEAR,
    };

    /// Root, intermediate and leaf keys, generated once: RSA key generation dominates these tests.
    static KEYS: LazyLock<[PrivateKey; 3]> =
        LazyLock::new(|| [new_key().unwrap(), new_key().unwrap(), new_key().unwrap()]);

    /// `after` the fixed whole second every test certificate's window opens, so no case reads the clock.
    fn issued(after: Duration) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000) + after // 2027-01-15 08:00 UTC
    }

    /// Builds root, intermediate and leaf from `certs`, each signed by the one above it, and verifies at `at` a token
    /// whose own times are valid then, so only the chain can refuse it.
    fn verify_chain(certs: [Cert; 3], at: SystemTime) -> Result<(), AttestError> {
        let subjects = ["CN=Root", "CN=Intermediate", "CN=Leaf"];
        let [root, intermediate, leaf] = [0, 1, 2].map(|i| {
            let Cert {
                issuer,
                ca,
                lifetime,
            } = certs[i];
            let window = |t: SystemTime| Time::try_from(t).unwrap();
            let validity = Validity::new(window(issued(Duration::ZERO)), window(issued(lifetime)));
            let signer = &KEYS[i.saturating_sub(1)];
            let serial = [1, 2, 3][i];
            certificate(subjects[i], issuer, ca, &KEYS[i], signer, serial, validity)
                .unwrap()
                .to_der()
                .unwrap()
        });
        let attester = Simulated {
            chain: [leaf, intermediate, root],
            leaf_key: SigningKey::new(KEYS[2].clone()),
            image_digest: "sha256:1".to_owned(),
            hwmodel: "GCP_INTEL_TDX".to_owned(),
            overrides: ClaimOverrides::default(),
        };
        let binding = Binding::new([1; 32], b"key");
        let mut claims = attester.claims("aud", &binding.nonces());
        let now = at.duration_since(UNIX_EPOCH).unwrap().as_secs();
        (claims.iat, claims.nbf, claims.exp) = (now, now, now + 3600);
        let token = attester.sign_raw(
            &Simulated::header_with(&attester.chain),
            &serde_json::to_value(claims).unwrap(),
        );
        let policy = Policy {
            root_der: attester.root_der().to_vec(),
            issuer: GOOGLE_ISSUER.to_owned(),
            audience: "aud".to_owned(),
            hardware: vec!["GCP_INTEL_TDX".to_owned()],
            image_digests: vec!["sha256:1".to_owned()],
            require_stable: true,
            clock_skew: Duration::ZERO,
        };
        verify(&token, &policy, &binding, at).map(drop)
    }

    /// Each refusal differs from the honest chain at the same instant in one field of one certificate, so it can only
    /// come from the check its case names.
    #[test]
    fn each_certificate_is_checked_for_its_issuer_ca_flag_and_validity() {
        let (soon, later) = (issued(Duration::from_secs(60)), issued(2 * HOUR));
        let expired = |cert: Cert| Cert {
            lifetime: HOUR,
            ..cert
        };
        let not_ca = |cert: Cert| Cert { ca: false, ..cert };
        let cases = [
            ("honest", [ROOT, INTERMEDIATE, LEAF], soon, Ok(())),
            (
                "honest, two hours on",
                [ROOT, INTERMEDIATE, LEAF],
                later,
                Ok(()),
            ),
            (
                "intermediate signed by the root but naming another issuer",
                [
                    ROOT,
                    Cert {
                        issuer: "CN=Not The Root",
                        ..INTERMEDIATE
                    },
                    LEAF,
                ],
                soon,
                Err(AttestError::Chain("intermediate")),
            ),
            (
                "root not a CA",
                [not_ca(ROOT), INTERMEDIATE, LEAF],
                soon,
                Err(AttestError::Chain("CA constraints")),
            ),
            (
                "intermediate not a CA",
                [ROOT, not_ca(INTERMEDIATE), LEAF],
                soon,
                Err(AttestError::Chain("CA constraints")),
            ),
            (
                "root expired",
                [expired(ROOT), INTERMEDIATE, LEAF],
                later,
                Err(AttestError::CertificateTime("root")),
            ),
            (
                "intermediate expired",
                [ROOT, expired(INTERMEDIATE), LEAF],
                later,
                Err(AttestError::CertificateTime("intermediate")),
            ),
            (
                "leaf expired",
                [ROOT, INTERMEDIATE, expired(LEAF)],
                later,
                Err(AttestError::CertificateTime("leaf")),
            ),
        ];
        for (case, certs, at, expected) in cases {
            assert_eq!(verify_chain(certs, at), expected, "{case}");
        }
    }
}
