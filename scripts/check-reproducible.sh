#!/usr/bin/env bash
# Builds the server image twice from scratch and fails unless both builds have the same digest.
set -euo pipefail
cd "$(dirname "$0")/.."
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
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
