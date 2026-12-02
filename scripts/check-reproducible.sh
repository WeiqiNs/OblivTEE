#!/usr/bin/env bash
# Builds the server image twice from scratch and fails unless both builds have the same digest. SOURCE_DATE_EPOCH
# defaults to 0, as in the release workflow, so a reviewer's build can match the released digest; the release builds
# with BuildKit v0.35.1 (pinned in .github/workflows/release.yml), and other BuildKit versions may differ.
set -euo pipefail
cd "$(dirname "$0")/.."
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
digest() {
    docker buildx build --no-cache --quiet \
        --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
        --output type=oci,dest=/dev/null,rewrite-timestamp=true \
        --metadata-file "$1" . >/dev/null
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$1"
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
first=$(digest "$tmp/first.json")
second=$(digest "$tmp/second.json")
echo "first:  $first"
echo "second: $second"
[ "$first" = "$second" ] || { echo "NOT reproducible" >&2; exit 1; }
echo "reproducible: $first"
