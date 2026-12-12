#!/usr/bin/env bash
# Puts back the parts of this repository's GitHub Pages site that another
# workflow published. A Pages deploy replaces the whole site, so the kernel
# workflow and the release workflow each rebuild the other's part from the
# live site before they deploy. Every part is verified with the release keys
# built into this checkout before it is kept; a part that does not verify
# stops the deploy. A part never published yet (no latest file) is skipped.
#
# It also puts scripts/verify-iso.sh at the site's root as get.sh, the one
# command that downloads the latest ISO and checks it:
#
#   curl -fsSL https://sleek-inc.github.io/lxc-ui-distro/get.sh | bash
#
#   scripts/site.sh OUTDIR PART...      PART: kernel or releases
set -euo pipefail

SITE="${SITE:-https://sleek-inc.github.io/lxc-ui-distro}"
here="$(cd "$(dirname "$0")/.." && pwd)"
out="$1"
shift

for part in "$@"; do
	case "${part}" in
	kernel) required_re='^linux-lxcui-.*\.pkg\.tar\.zst$' ;;
	# A release keeps lxcui-install, the answers checker for each computer
	# and any fixed packages it ships.
	releases) required_re='^(lxcui-install_linux_amd64|lxcui-check_(linux|darwin|windows)_(amd64|arm64)(\.exe)?|[a-z0-9][a-z0-9+_.-]*-x86_64\.pkg\.tar\.zst)$' ;;
	*) echo "site: unknown part ${part}" >&2; exit 2 ;;
	esac
	code="$(curl -sS -o "${RUNNER_TEMP:-/tmp}/latest" -w '%{http_code}' "${SITE}/${part}/latest")"
	if [[ "${code}" == 404 ]]; then
		echo "site: ${part}: nothing published yet"
		continue
	fi
	[[ "${code}" == 200 ]] || { echo "site: ${part}/latest: HTTP ${code}" >&2; exit 1; }
	tag="$(tr -d '[:space:]' <"${RUNNER_TEMP:-/tmp}/latest")"
	[[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "site: ${part}/latest names ${tag:-nothing}" >&2; exit 1; }
	dir="${out}/${part}/${tag}"
	mkdir -p "${dir}"
	for f in SHA256SUMS SHA256SUMS.mldsa87.sig SHA256SUMS.ed25519.sig; do
		curl -fsS -o "${dir}/${f}" "${SITE}/${part}/${tag}/${f}"
	done
	required=()
	while read -r _ name; do
		if [[ "${name}" =~ ${required_re} ]]; then
			curl -fsS -o "${dir}/${name}" "${SITE}/${part}/${tag}/${name}"
			required+=("${name}")
		fi
	done <"${dir}/SHA256SUMS"
	if [[ "${part}" == kernel ]]; then
		[[ "${#required[@]}" -eq 1 ]] || { echo "site: kernel ${tag} lists ${#required[@]} files to keep, want 1" >&2; exit 1; }
	else
		[[ " ${required[*]} " == *" lxcui-install_linux_amd64 "* ]] || { echo "site: releases ${tag} lists no lxcui-install_linux_amd64" >&2; exit 1; }
	fi
	(cd "${here}" && go run ./scripts/sitecheck "${dir}" "${tag}" "${required[@]}")
	printf '%s\n' "${tag}" >"${out}/${part}/latest"
done

mkdir -p "${out}"
install -m 0644 "${here}/scripts/verify-iso.sh" "${out}/get.sh"
