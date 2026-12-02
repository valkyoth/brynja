#!/usr/bin/env bash
set -euo pipefail

python3 scripts/standards/check-standards-ledger.py --local-fetch-inputs
VERIFY_LOCAL_REFERENCE_FILES=0 scripts/standards/verify-local-references.sh
mkdir -p references/local

while read -r filename url role; do
    [[ -n "${filename:-}" ]] || continue
    [[ "$filename" != \#* ]] || continue
    [[ -n "${role:-}" && "$filename" != */* ]] || exit 1
    destination="references/local/$filename"
    [[ ! -L "$destination" ]] || exit 1
    [[ -f "$destination" ]] && continue
    [[ ! -e "$destination" ]] || exit 1
    expected_hash="$(
        sed -n "s/^\\([0-9a-f]\\{64\\}\\)  ${filename//./\\.}$/\\1/p" \
            references/LOCAL_SHA256SUMS
    )"
    if [[ -z "$expected_hash" ]]; then
        echo "missing independently reviewed SHA-256 pin for $filename" >&2
        exit 1
    fi
    temporary="$(mktemp "references/local/.fetch-XXXXXXXX")"
    trap 'rm -f "$temporary"' EXIT HUP INT TERM
    status="$(curl --disable --fail --silent --show-error --proto '=https' --tlsv1.2 \
        --connect-timeout 10 --max-time 120 --max-filesize 16777216 \
        --write-out '%{response_code}' "$url" --output "$temporary")"
    [[ "$status" == 200 ]] || { echo "unexpected HTTP status $status for $filename" >&2; exit 1; }
    test -s "$temporary"
    actual_hash="$(sha256sum "$temporary" | awk '{print $1}')"
    if [[ "$actual_hash" != "$expected_hash" ]]; then
        echo "$filename differs from its independently reviewed pin" >&2
        exit 1
    fi
    mv "$temporary" "$destination"
    trap - EXIT HUP INT TERM
done < references/LOCAL_SOURCES

scripts/standards/lock-local-references.sh
echo "Local-only references match the independently reviewed source pins."
