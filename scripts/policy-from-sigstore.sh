#!/usr/bin/env bash
# Prints the linux/amd64 image digest of a release, but only if its build provenance verifies through Sigstore as
# produced by this repository's release workflow on a v* tag. That digest is the one Confidential Space attests
# (the release index also carries BuildKit's provenance attachment, so its own digest is not the attested one), so
# its output is what to pass as the client's --image-digest. Requires the GitHub CLI and python3.
# Usage: scripts/policy-from-sigstore.sh v0.1.0
set -euo pipefail
tag="$1"
image="ghcr.io/weiqins/oblivtee-server"
gh attestation verify "oci://$image:$tag" --repo WeiqiNs/OblivTEE \
    --signer-workflow WeiqiNs/OblivTEE/.github/workflows/release.yml --format json |
    python3 -c '
import json, sys
results = json.load(sys.stdin)
refs = {r["verificationResult"]["signature"]["certificate"]["sourceRepositoryRef"] for r in results}
if not all(ref.startswith("refs/tags/v") for ref in refs):
    sys.exit(f"provenance is not from a release tag: {refs}")
' >&2
token=$(curl -s "https://ghcr.io/token?scope=repository:weiqins/oblivtee-server:pull" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl -s -H "Authorization: Bearer $token" -H "Accept: application/vnd.oci.image.index.v1+json" \
    "https://ghcr.io/v2/weiqins/oblivtee-server/manifests/$tag" |
    python3 -c '
import json, sys
index = json.load(sys.stdin)
amd64 = [m["digest"] for m in index["manifests"] if m.get("platform", {}) == {"architecture": "amd64", "os": "linux"}]
if len(amd64) != 1:
    sys.exit("expected exactly one linux/amd64 image in the release index")
print(amd64[0])
'
