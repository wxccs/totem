#!/usr/bin/env bash
#
# Enforce the dependency license allow-list with go-licenses.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
allowlist="${repo_root}/scripts/license-allowlist.txt"

if ! command -v go-licenses >/dev/null 2>&1; then
	echo "error: go-licenses is not installed (run 'make tools')" >&2
	exit 1
fi

allowed="$(grep -Ev '^[[:space:]]*(#|$)' "${allowlist}" | paste -sd, -)"
if [[ -z "${allowed}" ]]; then
	echo "error: ${allowlist} contains no license identifiers" >&2
	exit 1
fi

cd "${repo_root}"
go-licenses check ./... --allowed_licenses="${allowed}"
