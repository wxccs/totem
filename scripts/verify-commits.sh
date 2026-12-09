#!/usr/bin/env bash
#
# Verify that every commit in the given revision range is signed by a GPG
# key listed in scripts/trusted-keys.txt.
#
# Usage:
#   scripts/verify-commits.sh [<rev-range>]
#
# <rev-range> defaults to HEAD (the checked-out commit only).

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
trusted_file="${repo_root}/scripts/trusted-keys.txt"
range="${1:-HEAD}"

cd "${repo_root}"

if ! command -v gpg >/dev/null 2>&1; then
	echo "error: gpg is required to verify commit signatures" >&2
	exit 1
fi

trusted="$(grep -Ev '^[[:space:]]*(#|$)' "${trusted_file}" | tr '[:lower:]' '[:upper:]')"
if [[ -z "${trusted}" ]]; then
	echo "error: ${trusted_file} contains no fingerprints" >&2
	exit 1
fi

if [[ "${range}" == *".."* ]]; then
	commits="$(git rev-list --no-merges --reverse "${range}")"
else
	commits="$(git rev-list --no-merges -n 1 "${range}")"
fi

failed=0
for sha in ${commits}; do
	if ! raw="$(git verify-commit --raw "${sha}" 2>&1)"; then
		echo "FAIL ${sha}: not signed or signature does not verify" >&2
		failed=1
		continue
	fi

	fingerprint="$(printf '%s\n' "${raw}" | awk '/VALIDSIG/ { for (i = 1; i <= NF; i++) if ($i == "VALIDSIG") { print $(i + 1); exit } }')"
	fingerprint="$(printf '%s' "${fingerprint}" | tr '[:lower:]' '[:upper:]')"
	if [[ -z "${fingerprint}" ]] || ! printf '%s\n' "${trusted}" | grep -Fxq "${fingerprint}"; then
		echo "FAIL ${sha}: signed by untrusted key ${fingerprint:-unknown}" >&2
		failed=1
		continue
	fi

	echo "OK   ${sha}: signed by ${fingerprint}"
done

if [[ "${failed}" -ne 0 ]]; then
	echo "commit signature verification failed" >&2
	exit 1
fi

echo "all commits in range '${range}' are signed by trusted keys"
