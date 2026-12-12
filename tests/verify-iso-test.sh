#!/usr/bin/env bash
# Tests scripts/verify-iso.sh with real OpenSSL (3.5 or newer): a test root,
# keyring and release key made here, one good release and each way it can
# be wrong, then the real published keyring under the real root.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
v="${here}/scripts/verify-iso.sh"
t="$(mktemp -d)"
trap 'rm -rf "${t}"' EXIT
fails=0

raw() { openssl pkey -in "$1" -pubout -outform DER | tail -c "$2"; }
b64() { base64 -w0 <"$1"; }
sign() { # KEY IN OUT [CONTEXT]
	local o=()
	[[ -z "${4:-}" ]] || o=(-pkeyopt "context-string:$4")
	openssl pkeyutl -sign -inkey "$1" -rawin -in "$2" -out "$3" "${o[@]}"
}
same() { # A B: the two files have the same bytes (the archlinux image has no cmp)
	[[ "$(openssl dgst -sha256 -r <"$1")" == "$(openssl dgst -sha256 -r <"$2")" ]]
}
expect() { # ok|fail DESC CMD...
	local want="$1" desc="$2" got=ok
	shift 2
	"$@" >"${t}/out" 2>&1 || got=fail
	if [[ "${got}" == "${want}" ]]; then
		echo "  ok    ${desc}"
	else
		echo "  FAIL  ${desc} (wanted ${want}, got ${got})"
		sed 's/^/        /' "${t}/out"
		fails=$((fails + 1))
	fi
}

mkdir -p "${t}/root" "${t}/ring" "${t}/rel" "${t}/other"
openssl genpkey -algorithm SLH-DSA-SHA2-256s -out "${t}/root/slh.pem"
openssl genpkey -algorithm ED25519 -out "${t}/root/ed.pem"
raw "${t}/root/slh.pem" 64 >"${t}/root/root-slhdsa-sha2-256s.pub"
raw "${t}/root/ed.pem" 32 >"${t}/root/root-ed25519.pub"
fp="$(cat "${t}/root/root-slhdsa-sha2-256s.pub" "${t}/root/root-ed25519.pub" | sha256sum | cut -c1-32)"

relkey() { # DIR
	openssl genpkey -algorithm ML-DSA-87 -out "$1/m.pem"
	openssl genpkey -algorithm ED25519 -out "$1/e.pem"
	raw "$1/m.pem" 2592 >"$1/m.raw"
	raw "$1/e.pem" 32 >"$1/e.raw"
	echo "key $(cat "$1/m.raw" "$1/e.raw" | sha256sum | cut -c1-32) $(b64 "$1/m.raw") $(b64 "$1/e.raw")"
}
{
	echo "sleek-inc release keyring v1"
	echo "serial 1"
	relkey "${t}/rel"
} >"${t}/ring/KEYRING"
relkey "${t}/other" >/dev/null
sign "${t}/root/slh.pem" "${t}/ring/KEYRING" "${t}/ring/KEYRING.slhdsa.sig" sleek-inc/keyring/v1
sign "${t}/root/ed.pem" "${t}/ring/KEYRING" "${t}/ring/KEYRING.ed25519.sig"

release() { # DIR VERSION SIGNERDIR
	mkdir -p "$1"
	head -c 4096 /dev/urandom >"$1/lxcui-$2-x86_64.iso"
	{
		(cd "$1" && sha256sum "lxcui-$2-x86_64.iso")
		printf '%s  release\n' "$(printf '%s\n' "$2" | sha256sum | cut -c1-64)"
	} >"$1/SHA256SUMS"
	sign "$3/m.pem" "$1/SHA256SUMS" "$1/SHA256SUMS.mldsa87.sig" sleek-inc/release/v1
	sign "$3/e.pem" "$1/SHA256SUMS" "$1/SHA256SUMS.ed25519.sig"
}
release "${t}/good" v0.1.0 "${t}/rel"
release "${t}/stranger" v0.1.0 "${t}/other"

export LXCUI_VERIFY_TEST_ROOT="${t}/root" LXCUI_VERIFY_TEST_FP="${fp}" LXCUI_VERIFY_KEYRING_DIR="${t}/ring"
expect ok "a good release verifies to the root" bash "${v}" "${t}/good/lxcui-v0.1.0-x86_64.iso"
expect fail "a manifest from a key the keyring does not list" bash "${v}" "${t}/stranger/lxcui-v0.1.0-x86_64.iso"

cp -r "${t}/good" "${t}/renamed"
mv "${t}/renamed/lxcui-v0.1.0-x86_64.iso" "${t}/renamed/lxcui-v0.2.0-x86_64.iso"
expect fail "an ISO renamed to a newer version (the release line names another)" bash "${v}" "${t}/renamed/lxcui-v0.2.0-x86_64.iso"

cp -r "${t}/good" "${t}/tampered"
printf 'x' >>"${t}/tampered/lxcui-v0.1.0-x86_64.iso"
expect fail "a changed ISO" bash "${v}" "${t}/tampered/lxcui-v0.1.0-x86_64.iso"

cp -r "${t}/good" "${t}/edsig"
cp "${t}/stranger/SHA256SUMS.ed25519.sig" "${t}/edsig/"
expect fail "an Ed25519 signature from another key" bash "${v}" "${t}/edsig/lxcui-v0.1.0-x86_64.iso"

cp -r "${t}/ring" "${t}/badring"
sed -i 's/^serial 1$/serial 2/' "${t}/badring/KEYRING"
expect fail "a keyring changed after signing" env LXCUI_VERIFY_KEYRING_DIR="${t}/badring" bash "${v}" "${t}/good/lxcui-v0.1.0-x86_64.iso"
expect fail "a root that does not match the fingerprint" env LXCUI_VERIFY_TEST_FP=00000000000000000000000000000000 bash "${v}" "${t}/good/lxcui-v0.1.0-x86_64.iso"

# No arguments: download the latest release into the current folder, then
# check it. The release comes from a local folder laid out like GitHub Pages.
mkdir -p "${t}/site/v0.1.0" "${t}/get" "${t}/have" "${t}/havebad" "${t}/pipe" "${t}/cut"
echo v0.1.0 >"${t}/site/latest"
cp "${t}/good"/* "${t}/site/v0.1.0/"
export LXCUI_VERIFY_RELEASE_DIR="${t}/site"
inside() { (cd "$1" && shift && "$@"); }
expect ok "no arguments: the latest release is fetched and verified" inside "${t}/get" bash "${v}"
expect ok "the fetched ISO is in the folder" same "${t}/get/lxcui-v0.1.0-x86_64.iso" "${t}/good/lxcui-v0.1.0-x86_64.iso"
# $1 is for the inner bash to expand.
# shellcheck disable=SC2016
expect ok "piped into bash, as get.sh is" inside "${t}/pipe" bash -c 'bash <"$1"' _ "${v}"
head -c "$(($(wc -c <"${v}") / 2))" "${v}" >"${t}/half.sh"
# $1 is for the inner bash to expand.
# shellcheck disable=SC2016
expect fail "a script cut off in transit runs nothing" inside "${t}/cut" bash -c 'bash <"$1"' _ "${t}/half.sh"
expect fail "and leaves the folder empty" test -n "$(ls -A "${t}/cut")"

# An ISO already in the folder is checked, not fetched: the site has none.
mkdir -p "${t}/noiso/v0.1.0"
echo v0.1.0 >"${t}/noiso/latest"
cp "${t}/good"/SHA256SUMS* "${t}/noiso/v0.1.0/"
cp "${t}/good/lxcui-v0.1.0-x86_64.iso" "${t}/have/"
expect ok "an ISO already in the folder is checked, not fetched" inside "${t}/have" env LXCUI_VERIFY_RELEASE_DIR="${t}/noiso" bash "${v}"
cp "${t}/tampered/lxcui-v0.1.0-x86_64.iso" "${t}/havebad/"
expect fail "a changed ISO already in the folder" inside "${t}/havebad" env LXCUI_VERIFY_RELEASE_DIR="${t}/noiso" bash "${v}"

mkdir -p "${t}/badlatest" "${t}/strangersite/v0.1.0" "${t}/get2" "${t}/get3"
echo '../v0.1.0' >"${t}/badlatest/latest"
expect fail "a latest file that does not name a version" inside "${t}/get2" env LXCUI_VERIFY_RELEASE_DIR="${t}/badlatest" bash "${v}"
echo v0.1.0 >"${t}/strangersite/latest"
cp "${t}/stranger"/* "${t}/strangersite/v0.1.0/"
expect fail "a site whose manifest no listed key signed" inside "${t}/get3" env LXCUI_VERIFY_RELEASE_DIR="${t}/strangersite" bash "${v}"

# --file: another file of the latest release, listed in its manifest.
mkdir -p "${t}/fsite/v0.1.0" "${t}/fget" "${t}/fbad" "${t}/fbadsite/v0.1.0" "${t}/fnone"
echo v0.1.0 >"${t}/fsite/latest"
cp "${t}/good/lxcui-v0.1.0-x86_64.iso" "${t}/fsite/v0.1.0/"
printf '#!/bin/sh\necho checker\n' >"${t}/fsite/v0.1.0/lxcui-check_linux_amd64"
{
	(cd "${t}/fsite/v0.1.0" && sha256sum lxcui-v0.1.0-x86_64.iso lxcui-check_linux_amd64)
	printf '%s  release\n' "$(printf '%s\n' v0.1.0 | sha256sum | cut -c1-64)"
} >"${t}/fsite/v0.1.0/SHA256SUMS"
sign "${t}/rel/m.pem" "${t}/fsite/v0.1.0/SHA256SUMS" "${t}/fsite/v0.1.0/SHA256SUMS.mldsa87.sig" sleek-inc/release/v1
sign "${t}/rel/e.pem" "${t}/fsite/v0.1.0/SHA256SUMS" "${t}/fsite/v0.1.0/SHA256SUMS.ed25519.sig"
export LXCUI_VERIFY_RELEASE_DIR="${t}/fsite"
expect ok "--file fetches a listed file of the latest release and verifies it" inside "${t}/fget" bash "${v}" --file lxcui-check_linux_amd64
expect ok "the fetched file is in the folder, executable" test -x "${t}/fget/lxcui-check_linux_amd64"
expect ok "and is the published one" same "${t}/fget/lxcui-check_linux_amd64" "${t}/fsite/v0.1.0/lxcui-check_linux_amd64"
expect fail "--file of a file the release does not have" inside "${t}/fnone" bash "${v}" --file lxcui-check_plan9_amd64
expect fail "--file with a path in the name" inside "${t}/fnone" bash "${v}" --file ../SHA256SUMS
expect fail "and nothing reached the folder" test -n "$(ls -A "${t}/fnone")"
cp "${t}/fsite/v0.1.0"/* "${t}/fbadsite/v0.1.0/"
echo v0.1.0 >"${t}/fbadsite/latest"
printf 'x' >>"${t}/fbadsite/v0.1.0/lxcui-check_linux_amd64"
expect fail "--file of a changed file" inside "${t}/fbad" env LXCUI_VERIFY_RELEASE_DIR="${t}/fbadsite" bash "${v}" --file lxcui-check_linux_amd64
expect fail "leaves no file behind" test -e "${t}/fbad/lxcui-check_linux_amd64"
unset LXCUI_VERIFY_RELEASE_DIR

unset LXCUI_VERIFY_TEST_ROOT LXCUI_VERIFY_TEST_FP LXCUI_VERIFY_KEYRING_DIR
expect ok "the real keyring on GitHub Pages verifies under the real root" bash "${v}" --keyring
expect fail "the real root does not accept the test keyring" env LXCUI_VERIFY_KEYRING_DIR="${t}/ring" bash "${v}" --keyring

((fails == 0)) || { echo "verify-iso: ${fails} case(s) failed"; exit 1; }
echo "verify-iso: every case passed (OpenSSL $(openssl version | cut -d' ' -f2))"
