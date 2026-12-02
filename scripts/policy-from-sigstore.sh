#!/usr/bin/env bash
# Prints the linux/amd64 image digest of a release, but only if its build provenance verifies through Sigstore as
# produced by this repository's release workflow for exactly this tag. That digest is the one Confidential Space
# attests (the release index also carries BuildKit's provenance attachment, so its own digest is not the attested
# one), so its output is what to pass as the client's --image-digest. Requires the GitHub CLI, curl and python3.
#
# The printed digest is bound to the verified one: the index is fetched by the digest the provenance names and its
# hash is checked, so re-pointing the tag after verification cannot change the answer.
# Usage: scripts/policy-from-sigstore.sh v0.1.0
set -euo pipefail
tag="$1"
repo="weiqins/oblivtee-server"
verified=$(gh attestation verify "oci://ghcr.io/$repo:$tag" --repo WeiqiNs/OblivTEE \
    --cert-identity-regex '^https://github\.com/WeiqiNs/OblivTEE/\.github/workflows/release\.yml@refs/tags/v[^@]*$' \
    --deny-self-hosted-runners --format json)
index_digest=$(python3 -c '
import json, sys
tag, results = sys.argv[1], json.loads(sys.argv[2])
refs = {r["verificationResult"]["signature"]["certificate"]["sourceRepositoryRef"] for r in results}
if refs != {f"refs/tags/{tag}"}:
    sys.exit(f"provenance is not from tag {tag}: {sorted(refs)}")
subjects = {s["digest"]["sha256"] for r in results for s in r["verificationResult"]["statement"]["subject"]}
if len(subjects) != 1:
    sys.exit(f"expected one attested digest, got {sorted(subjects)}")
print(subjects.pop())
' "$tag" "$verified")
token=$(curl -fsS "https://ghcr.io/token?scope=repository:$repo:pull" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
curl -fsS -H "Authorization: Bearer $token" -H "Accept: application/vnd.oci.image.index.v1+json" \
    "https://ghcr.io/v2/$repo/manifests/sha256:$index_digest" |
    python3 -c '
import hashlib, json, sys
expected, body = sys.argv[1], sys.stdin.buffer.read()
if hashlib.sha256(body).hexdigest() != expected:
    sys.exit("the registry returned an index that does not match the attested digest")
amd64 = [m["digest"] for m in json.loads(body)["manifests"]
         if m.get("platform", {}) == {"architecture": "amd64", "os": "linux"}]
if len(amd64) != 1:
    sys.exit("expected exactly one linux/amd64 image in the release index")
print(amd64[0])
' "$index_digest"
