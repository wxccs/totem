#!/usr/bin/env bash
#
# Prepare a freshly cloned working copy for mandatory signed commits.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

if ! command -v gpg >/dev/null 2>&1; then
	echo "error: gpg is not installed" >&2
	exit 1
fi

git config commit.gpgsign true

signing_key="$(git config user.signingkey || true)"
if [[ -z "${signing_key}" ]]; then
	echo "error: git user.signingkey is not configured" >&2
	echo "configure it with: git config user.signingkey <fingerprint>" >&2
	exit 1
fi

if ! git config --get commit.gpgsign | grep -qx true; then
	echo "error: failed to enable commit.gpgsign" >&2
	exit 1
fi

echo "commit signing enabled with key ${signing_key}"
