#!/usr/bin/env bash
# Checks a downloaded LXC UI OS ISO all the way up to the offline root key:
#
#   root key (built into this script, fingerprint below)
#     signs KEYRING (SLH-DSA-SHA2-256s + Ed25519), fetched from GitHub Pages
#       which lists release keys (ML-DSA-87 + Ed25519)
#         one of which signs SHA256SUMS, whose release line names the version
#           which lists the ISO's SHA-256
#
# With no arguments it downloads the latest release into the current folder
# first (the ISO from the GitHub release, its signed manifest from GitHub
# Pages), then checks it. An ISO of that release already in the folder is not
# downloaded again, only checked:
#
#   curl -fsSL https://sleek-inc.github.io/lxc-ui-distro/get.sh | bash
#
# The official LXC UI website, with the LXC UI OS docs, is
# https://lxc-ui.sleek-inc.app/os/; GitHub Pages only serves signed files.
#
# get.sh on GitHub Pages is this file. To check an ISO you already have, with
# the SHA256SUMS and both .sig files from its GitHub release beside it:
#
#   bash verify-iso.sh lxcui-v0.1.0-x86_64.iso
#
# It needs OpenSSL 3.5 or newer (macOS: brew install openssl@3) and curl.
# Compare the root fingerprint it prints with the one in the README of
# github.com/sleek-inc/lxc-ui-distro.
#
#   bash verify-iso.sh --keyring     checks only the published keyring
#
# --file NAME fetches another file of the latest release from GitHub Pages
# into the current folder, such as lxcui-check_darwin_arm64 (the answers
# checker), and checks it the same way:
#
#   curl -fsSL https://sleek-inc.github.io/lxc-ui-distro/get.sh | bash -s -- --file lxcui-check_linux_amd64
set -euo pipefail

# Everything runs inside main, called on the last line, so a copy of this
# script cut off in transit (curl | bash) runs nothing.
main() {
	ROOT_FP="42792a8affe7fc31d48d841640c15ab9"
	ROOT_SLH_B64="Dr6p85kCaAZZi2GzPk2C6BbZQ/2NQgeECoUdNjrYNZYyw1oEwJI0FxEjFyaiiAuivRik2XYVaXdwdf4YintF9w=="
	ROOT_ED_B64="ulE/MKN7R2hKpnYR9bRY9qATCdjSRi5bFZ+dPLpL0zc="
	KEYRING_URL="${LXCUI_KEYRING_URL:-https://sleek-inc.github.io/lxc-ui/keyring}"
	RELEASES_URL="https://sleek-inc.github.io/lxc-ui-distro/releases"
	ISO_URL="https://github.com/sleek-inc/lxc-ui-distro/releases/download"
	KEYRING_CONTEXT="sleek-inc/keyring/v1"
	KEYRING_HEADER="sleek-inc release keyring v1"
	RELEASE_CONTEXT="sleek-inc/release/v1"
	# DER SubjectPublicKeyInfo prefixes for raw public keys.
	SLH_SPKI="3050300b0609608648016503040318034100"     # SLH-DSA-SHA2-256s, 64 bytes
	MLDSA_SPKI="30820a32300b060960864801650304031303820a2100" # ML-DSA-87, 2592 bytes
	ED_SPKI="302a300506032b6570032100"                 # Ed25519, 32 bytes

	die() { echo "verify-iso: FAILED: $*" >&2; exit 1; }

	# A test may swap in its own root, never silently: it must say so.
	if [[ -n "${LXCUI_VERIFY_TEST_ROOT:-}" ]]; then
		echo "verify-iso: TEST ROOT in use, not the real one" >&2
		ROOT_SLH_B64="$(base64 <"${LXCUI_VERIFY_TEST_ROOT}/root-slhdsa-sha2-256s.pub" | tr -d '\n')"
		ROOT_ED_B64="$(base64 <"${LXCUI_VERIFY_TEST_ROOT}/root-ed25519.pub" | tr -d '\n')"
		ROOT_FP="${LXCUI_VERIFY_TEST_FP:?}"
	fi

	find_openssl() {
		local c
		for c in "${OPENSSL:-}" "$(brew --prefix openssl@4 2>/dev/null)/bin/openssl" "$(brew --prefix openssl@3 2>/dev/null)/bin/openssl" \
			/opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl /usr/bin/openssl "$(command -v openssl || true)"; do
			[[ -n "${c}" && -x "${c}" ]] || continue
			if "${c}" list -signature-algorithms 2>/dev/null | grep -q SLH-DSA-SHA2-256s &&
				"${c}" list -signature-algorithms 2>/dev/null | grep -q ML-DSA-87; then
				echo "${c}"
				return 0
			fi
		done
		return 1
	}
	OSSL="$(find_openssl)" || die "no OpenSSL with SLH-DSA and ML-DSA found; install OpenSSL 3.5 or newer (macOS: brew install openssl@3)"

	work="$(mktemp -d)"
	trap 'rm -rf "${work}"' EXIT

	sha256() { "${OSSL}" dgst -sha256 -r "$@" | cut -c1-64; }
	unhex() {
		local i
		for ((i = 0; i < ${#1}; i += 2)); do printf '%b' "\\x${1:i:2}"; done
	}
	b64d() { printf '%s' "$1" | "${OSSL}" base64 -d -A; }

	# der PREFIX RAWFILE OUT
	der() { { unhex "$1"; cat "$2"; } >"$3"; }

	# check KEY_DER MSG SIG [CONTEXT]
	check() {
		local opts=()
		[[ -z "${4:-}" ]] || opts=(-pkeyopt "context-string:$4")
		"${OSSL}" pkeyutl -verify -pubin -keyform DER -inkey "$1" -rawin -in "$2" -sigfile "$3" ${opts[@]+"${opts[@]}"} >/dev/null 2>&1
	}

	# 1. The root: the keys built in must match the fingerprint built in.
	b64d "${ROOT_SLH_B64}" >"${work}/root-slh.raw"
	b64d "${ROOT_ED_B64}" >"${work}/root-ed.raw"
	fp="$(cat "${work}/root-slh.raw" "${work}/root-ed.raw" | sha256 | cut -c1-32)"
	[[ "${fp}" == "${ROOT_FP}" ]] || die "the root keys in this script do not match its fingerprint"
	der "${SLH_SPKI}" "${work}/root-slh.raw" "${work}/root-slh.der"
	der "${ED_SPKI}" "${work}/root-ed.raw" "${work}/root-ed.der"

	# 2. The keyring, signed by the root with both algorithms.
	for f in KEYRING KEYRING.slhdsa.sig KEYRING.ed25519.sig; do
		if [[ -n "${LXCUI_VERIFY_KEYRING_DIR:-}" ]]; then
			cp "${LXCUI_VERIFY_KEYRING_DIR}/${f}" "${work}/${f}"
		else
			curl -fsS --proto =https --tlsv1.3 -o "${work}/${f}" "${KEYRING_URL}/${f}" || die "could not download ${KEYRING_URL}/${f}"
		fi
	done
	[[ "$(head -n 1 "${work}/KEYRING")" == "${KEYRING_HEADER}" ]] || die "KEYRING is not a release keyring"
	check "${work}/root-slh.der" "${work}/KEYRING" "${work}/KEYRING.slhdsa.sig" "${KEYRING_CONTEXT}" || die "the keyring's SLH-DSA signature does not verify under root ${ROOT_FP}"
	check "${work}/root-ed.der" "${work}/KEYRING" "${work}/KEYRING.ed25519.sig" || die "the keyring's Ed25519 signature does not verify under root ${ROOT_FP}"
	serial="$(sed -n 's/^serial \([0-9][0-9]*\)$/\1/p' "${work}/KEYRING")"
	[[ -n "${serial}" ]] || die "KEYRING has no serial"
	echo "root      ${ROOT_FP}"
	echo "keyring   serial ${serial}, both signatures verified"

	if [[ "${1:-}" == "--keyring" ]]; then
		awk '/^key /{print "  release key " $2}' "${work}/KEYRING"
		exit 0
	fi

	# 3. The manifest, signed by a release key the keyring lists. With no ISO
	# named, fetch the latest release first: its manifest into the work folder,
	# its ISO (or the --file named) into this one unless it is already here.
	iso="${1:-}"
	want_file=""
	if [[ "${iso}" == "--file" ]]; then
		want_file="${2:-}"
		[[ "${want_file}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "${want_file}" != SHA256SUMS* ]] || die "--file needs the name of a file in the release, such as lxcui-check_linux_amd64"
		iso=""
	fi
	if [[ -z "${iso}" ]]; then
		if [[ -n "${LXCUI_VERIFY_RELEASE_DIR:-}" ]]; then
			tag="$(tr -d '[:space:]' <"${LXCUI_VERIFY_RELEASE_DIR}/latest")"
		else
			tag="$(curl -fsS --proto =https --tlsv1.3 "${RELEASES_URL}/latest" | tr -d '[:space:]')" || die "could not read ${RELEASES_URL}/latest"
		fi
		[[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "the latest release is named ${tag:-nothing}, which is not a version"
		echo "latest    ${tag}"
		latest="${tag}"
		dir="${work}"
		for f in SHA256SUMS SHA256SUMS.mldsa87.sig SHA256SUMS.ed25519.sig; do
			if [[ -n "${LXCUI_VERIFY_RELEASE_DIR:-}" ]]; then
				cp "${LXCUI_VERIFY_RELEASE_DIR}/${tag}/${f}" "${dir}/${f}"
			else
				curl -fsS --proto =https --tlsv1.3 -o "${dir}/${f}" "${RELEASES_URL}/${tag}/${f}" || die "could not download ${RELEASES_URL}/${tag}/${f}"
			fi
		done
		iso="lxcui-${tag}-x86_64.iso"
		if [[ -n "${want_file}" ]]; then
			# Into the work folder: it reaches this folder only once checked.
			iso="${work}/fetched/${want_file}"
			mkdir -p "${work}/fetched"
			if [[ -n "${LXCUI_VERIFY_RELEASE_DIR:-}" ]]; then
				cp "${LXCUI_VERIFY_RELEASE_DIR}/${tag}/${want_file}" "${iso}" 2>/dev/null || die "the release has no ${want_file}"
			else
				echo "download  ${RELEASES_URL}/${tag}/${want_file}"
				curl -fsS --proto =https --tlsv1.3 -o "${iso}" "${RELEASES_URL}/${tag}/${want_file}" || die "could not download ${RELEASES_URL}/${tag}/${want_file}"
			fi
		elif [[ -f "${iso}" ]]; then
			echo "found     ${iso} in this folder; not downloading it again"
		elif [[ -n "${LXCUI_VERIFY_RELEASE_DIR:-}" ]]; then
			cp "${LXCUI_VERIFY_RELEASE_DIR}/${tag}/${iso}" "${iso}"
		else
			echo "download  ${ISO_URL}/${tag}/${iso}"
			bar=(-sS)
			[[ ! -t 2 ]] || bar=(--progress-bar)
			# -C - picks up a download that was cut off.
			curl -fL --proto =https "${bar[@]}" -C - -o "${iso}.part" "${ISO_URL}/${tag}/${iso}" ||
				die "could not download ${iso}. Run the same command again to pick up where it stopped; a release published minutes ago may not have its ISO yet"
			mv "${iso}.part" "${iso}"
		fi
	else
		[[ -f "${iso}" ]] || die "usage: bash verify-iso.sh lxcui-vX.Y.Z-x86_64.iso (in the folder with SHA256SUMS and its .sig files), or no arguments to download the latest release and check it"
		dir="$(dirname "${iso}")"
		for f in SHA256SUMS SHA256SUMS.mldsa87.sig SHA256SUMS.ed25519.sig; do
			[[ -f "${dir}/${f}" ]] || die "${dir}/${f} is missing: download it from the same release"
		done
	fi
	name="$(basename "${iso}")"
	signer=""
	while read -r tag kfp mb64 eb64; do
		[[ "${tag}" == key ]] || continue
		b64d "${mb64}" >"${work}/m.raw"
		b64d "${eb64}" >"${work}/e.raw"
		[[ "$(cat "${work}/m.raw" "${work}/e.raw" | sha256 | cut -c1-32)" == "${kfp}" ]] || die "keyring line for ${kfp} does not match its keys"
		der "${MLDSA_SPKI}" "${work}/m.raw" "${work}/m.der"
		der "${ED_SPKI}" "${work}/e.raw" "${work}/e.der"
		if check "${work}/m.der" "${dir}/SHA256SUMS" "${dir}/SHA256SUMS.mldsa87.sig" "${RELEASE_CONTEXT}" &&
			check "${work}/e.der" "${dir}/SHA256SUMS" "${dir}/SHA256SUMS.ed25519.sig"; then
			signer="${kfp}"
			break
		fi
	done <"${work}/KEYRING"
	[[ -n "${signer}" ]] || die "SHA256SUMS is not signed (ML-DSA-87 and Ed25519) by any release key in keyring serial ${serial}"
	echo "manifest  signed by release key ${signer}, both signatures verified"

	# 4. The release line names the version in the ISO's name (or the latest
	# release's, for --file), so an older signed manifest cannot pass for a
	# newer release.
	if [[ -n "${want_file}" ]]; then
		version="${latest}"
	else
		version="$(printf '%s\n' "${name}" | sed -n 's/^lxcui-\(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)-x86_64\.iso$/\1/p')"
		[[ -n "${version}" ]] || die "${name} is not named like a release ISO (lxcui-vX.Y.Z-x86_64.iso)"
	fi
	want="$(printf '%s\n' "${version}" | sha256)"
	grep -qx "${want}  release" "${dir}/SHA256SUMS" || die "SHA256SUMS is not the manifest of ${version}"
	echo "release   ${version}"

	# 5. The ISO itself.
	listed="$(awk -v n="${name}" '$2 == n {print $1}' "${dir}/SHA256SUMS")"
	[[ -n "${listed}" ]] || die "SHA256SUMS does not list ${name}"
	echo "hashing   ${name} ..."
	[[ "$(sha256 "${iso}")" == "${listed}" ]] || die "${name} does not match SHA256SUMS: do not use it. If a download was cut off, delete ${name} and run this again"
	if [[ -n "${want_file}" ]]; then
		mv -f "${iso}" "./${name}"
		chmod 0755 "./${name}"
	fi
	echo "OK: ${name} is release ${version}, signed by release key ${signer}, listed in keyring ${serial} under root ${ROOT_FP}"
}

main "$@"
