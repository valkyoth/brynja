#!/usr/bin/env bash
set -euo pipefail

python3 scripts/standards/check-standards-ledger.py --local-fetch-inputs
actual="$(find references/local -maxdepth 1 -type f -name '*.pdf' -printf '%f\n' | sort)"
sources="$(awk 'NF && $1 !~ /^#/ {print $1}' references/LOCAL_SOURCES | sort)"
[[ -n "$actual" && "$actual" == "$sources" ]] || {
    echo "local source manifest and downloaded set differ" >&2
    diff <(printf '%s\n' "$sources") <(printf '%s\n' "$actual") || true
    exit 1
}
# This script deliberately never computes or replaces the trust pins. New
# hashes must be obtained through an independent review channel and entered
# manually before fetch-local-references.sh can admit the bytes.
VERIFY_LOCAL_REFERENCE_FILES=1 scripts/standards/verify-local-references.sh
echo "Local-only reference bytes match the independently reviewed pins."
