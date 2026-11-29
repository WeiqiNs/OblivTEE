#!/usr/bin/env bash
# Prints the digest of IMAGE only if Sigstore shows it was signed by this repository's release workflow on a tag:
# the client's --image-digest then names exactly the logged, reproducible build. Requires cosign.
# Usage: scripts/policy-from-sigstore.sh ghcr.io/weiqins/oblivtee-server:v0.1.0
set -euo pipefail
image="$1"
identity='^https://github.com/WeiqiNs/OblivTEE/.github/workflows/release.yml@refs/tags/v.*$'
cosign verify "$image" \
    --certificate-identity-regexp "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --output json |
    python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["critical"]["image"]["docker-manifest-digest"])'
