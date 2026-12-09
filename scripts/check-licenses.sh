#!/usr/bin/env bash
#
# Enforce the dependency license allow-list with go-licenses. Modules that
# offer multiple licenses may rely on a documented allow-listed alternative
# listed in scripts/license-exceptions.txt.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
allowlist="${repo_root}/scripts/license-allowlist.txt"
exceptions="${repo_root}/scripts/license-exceptions.txt"

if ! command -v go-licenses >/dev/null 2>&1; then
	echo "error: go-licenses is not installed (run 'make tools')" >&2
	exit 1
fi

allowed="$(grep -Ev '^[[:space:]]*(#|$)' "${allowlist}")"
if [[ -z "${allowed}" ]]; then
	echo "error: ${allowlist} contains no license identifiers" >&2
	exit 1
fi

chosen=""
if [[ -f "${exceptions}" ]]; then
	chosen="$(grep -Ev '^[[:space:]]*(#|$)' "${exceptions}" || true)"
fi

cd "${repo_root}"

status=0
while IFS= read -r line; do
	[[ -z "${line}" ]] && continue

	module="$(printf '%s' "${line}" | cut -d, -f1)"
	license="$(printf '%s' "${line}" | cut -d, -f3)"

	if printf '%s\n' "${allowed}" | grep -Fxq "${license}"; then
		continue
	fi

	alternative="$(printf '%s\n' "${chosen}" | awk -v module="${module}" '$1 == module { print $2; exit }')"
	if [[ -n "${alternative}" ]] && printf '%s\n' "${allowed}" | grep -Fxq "${alternative}"; then
		continue
	fi

	echo "license not allowed: ${line}" >&2
	status=1
done < <(go-licenses csv ./... 2>/dev/null)

if [[ "${status}" -ne 0 ]]; then
	echo "license allow-list check failed" >&2
	exit 1
fi
