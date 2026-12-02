# Attestation design

Researched from Google's Confidential Space documentation on 2026-11-29:
- [Attestation token claims](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims)
- [Access resources not managed by Google Cloud IAM](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources)
- [Confidential VM supported configurations](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations)

Claims first marked **unconfirmed** were checked on real hardware; see "Confirmed on real hardware" below.

## What Confidential Space attests

- A workload container runs on a Confidential VM under Google's hardened launcher. The launcher measures the
  container and obtains a token from Google Cloud Attestation.
- The token is a JWT signed with RS256, issuer `https://confidentialcomputing.googleapis.com`. It comes in two forms:
  - **OIDC**: keys from `https://confidentialcomputing.googleapis.com/.well-known/openid-configuration` (`jwks_uri`),
    selected by `kid`.
  - **PKI**: the JWT header carries `x5c`, three DER certificates (leaf, intermediate, root). The root is published at
    `https://confidentialcomputing.googleapis.com/.well-known/attestation-pki-root` and rotates every 10 years.
- Claims we rely on: `iss`, `aud` (echoed from the request), `exp`/`iat`/`nbf` (the sample token lives one hour),
  `eat_nonce` (echoed nonces), `hwmodel`, `swname` (`CONFIDENTIAL_SPACE`), `dbgstat` (`disabled-since-boot` on the
  production image, `enabled` on the debug image), `secboot` (`true`),
  `submods.container.image_digest`, `submods.confidential_space.support_attributes` (`EXPERIMENTAL`, `USABLE`,
  `STABLE`, `LATEST`), and `submods.gce` for logging only.
- **`hwmodel` values documented:** `GCP_AMD_SEV`, `GCP_AMD_SEV_ES`, `GCP_INTEL_TDX`, `GCP_SHIELDED_VM`. **No SEV-SNP
  value is documented.** TDX tokens add `attester_tcb` and a `tdx` object (`gcp_attester_tcb_status`,
  `gcp_attester_tcb_date`, `tcb_evaluation_data_number`). Whether Confidential Space runs on SEV-SNP machines is
  **unconfirmed**; Confidential VMs in general support SEV-SNP on N2D (AMD Milan) in a few regions.

## How a workload binds its own data

The workload `POST`s to `http://localhost/v1/token` over the Unix socket `/run/container_launcher/teeserver.sock`
with JSON `{ "audience": ..., "token_type": "PKI", "nonces": [...] }`. Up to six nonces; the two pages disagree on
their length (8 to 88 bytes, or 10 to 74), so we use 64-character lowercase hex strings, which satisfy both. Rate
limit: 5 requests per second per project and region.

## Raw hardware evidence

Neither page says whether the container can read a raw SEV-SNP report (`/dev/sev-guest`) or TDX quote, or whether
the token embeds one. **Unconfirmed.** We therefore trust Google Cloud Attestation's signature as the verifier of the
hardware evidence, and say so in the threat model.

## Decisions

1. **Token type: PKI.** The client verifies the `x5c` chain against a pinned copy of Google's attestation root and
   needs no network access at verification time; recorded real tokens become self-contained test fixtures.
2. **Hardware: a policy setting, not a constant.** The verifier accepts the `hwmodel` values listed in its policy.
   The production policy is `GCP_INTEL_TDX` (the strongest documented option, with TCB claims; verified on
   hardware), with SEV-SNP to be added if Confidential Space supports it; `GCP_AMD_SEV` and `GCP_AMD_SEV_ES` lack SNP's memory-integrity protection and are
   accepted only by an explicit weaker policy.
3. **Binding:** nonce 1 is the client's fresh 32-byte nonce; nonce 2 is SHA-256 of the server's HPKE public key,
   both hex. A token is accepted only if both appear in `eat_nonce`, so it is fresh and names the key the client
   will encrypt to.
4. **Required claims:** `iss` as above, `aud` equal to the policy's audience, `swname = CONFIDENTIAL_SPACE`,
   `dbgstat = disabled-since-boot`, `secboot = true`, `support_attributes` containing `STABLE`, `image_digest` in the
   policy's allowed set (filled from the release's Sigstore provenance, `scripts/policy-from-sigstore.sh`), and `nbf <= now < exp` with a small skew.
5. **Simulation:** the `Simulated` attester issues tokens with the same format: an RS256 JWT with a three-certificate
   `x5c` chain under a test root. The same verifier code checks simulated and real tokens; only the pinned root
   differs.

## Consequence for the plan

The plan's "SEV-SNP" becomes "a confidential VM attested through Confidential Space, TDX or SEV-SNP". The threat
model's page-level adversary applies to both. The first cloud session confirms which machine types the free trial
allows and records real PKI tokens.

## Confirmed on real hardware (2026-11-29)

One Confidential Space VM (`c3-standard-4`, `--confidential-compute-type TDX`, image family `confidential-space`,
image `261100`) ran the released server image by its linux/amd64 digest for a few minutes; the project was deleted
afterwards. Findings:
- The token matched this document: RS256, a three-certificate `x5c` chain ending in Google's "Confidential Space
  Root CA" (SHA-1 `B9:51:20:74:2C:24:E3:AA:34:04:2E:1C:3B:A3:AA:D2:8B:21:23:21`, the published value; valid to 2034),
  one-hour lifetime, `eat_nonce` an array echoing both 64-character hex nonces, `hwmodel = GCP_INTEL_TDX`,
  `swversion = ["261100"]`, `dbgstat = disabled-since-boot`, support attributes `LATEST, STABLE, USABLE`.
- `submods.container.image_digest` is the **platform manifest** digest the VM was told to run (the reproducible
  `sha256:66b763ec...`), not the release index digest.
- TDX tokens carry `tdx.gcp_attester_tcb_status` (`UpToDate` here); the verifier now requires `UpToDate` for TDX.
- The launcher served the container's port 8080 directly on the VM's address (host networking).
- The documented `--confidential-compute-type` values for Confidential Space are `SEV` and `TDX`; SEV-SNP was not
  tried. The verifier's real-token test (`a_real_confidential_space_token_verifies_and_a_tampered_copy_does_not`)
  checks the recorded token against Google's root at its issue time.
