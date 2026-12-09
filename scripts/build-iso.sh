#!/usr/bin/env bash
# Builds the installer ISO: the archiso profile in iso/, lxcui-install built
# from this checkout, and a small writable FAT partition labelled CIDATA
# appended for the answers file.
#
# Heavy: needs a few GiB of RAM and about 10 GiB of disk. Run it on the build
# machine or in CI, never on a small machine.
#
#   scripts/build-iso.sh [OUTDIR]          on an Arch host, as root
#   scripts/build-iso.sh --docker [OUTDIR] on any Linux host with docker
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"

if [[ "${1:-}" == "--docker" ]]; then
	shift
	out="$(realpath -m "${1:-${here}/out}")"
	mkdir -p "${out}"
	exec docker run --rm --privileged \
		-e LXCUI_VERSION -e LXCUI_GO_TAGS -e SOURCE_DATE_EPOCH \
		-v "${here}:/src:ro" -v "${out}:/out" \
		archlinux:latest bash -c '
			set -euo pipefail
			pacman -Syu --noconfirm --needed archiso go git dosfstools mtools libisoburn >/dev/null
			git config --global --add safe.directory "*"
			cp -a /src /build && cd /build
			scripts/build-iso.sh /out'
fi

out="$(realpath -m "${1:-${here}/out}")"
work="$(mktemp -d /var/tmp/lxcui-iso.XXXXXX)"
trap 'rm -rf "${work}"' EXIT

[[ "$(id -u)" -eq 0 ]] || { echo "build-iso: run as root (mkarchiso needs it), or use --docker" >&2; exit 1; }
for tool in mkarchiso go xorriso mkfs.fat mcopy; do
	command -v "${tool}" >/dev/null || { echo "build-iso: ${tool} is missing (pacman -S archiso go libisoburn dosfstools mtools)" >&2; exit 1; }
done

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${here}" log -1 --format=%ct 2>/dev/null || date +%s)}"
# A release build names its version (LXCUI_VERSION=v0.1.0); other builds
# are named by date.
version="${LXCUI_VERSION:-$(date --date="@${SOURCE_DATE_EPOCH}" +%Y.%m.%d)}"
[[ "${version}" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|[0-9]{4}\.[0-9]{2}\.[0-9]{2})$ ]] || { echo "build-iso: bad version ${version}" >&2; exit 1; }
label="LXCUI_$(date --date="@${SOURCE_DATE_EPOCH}" +%Y%m)"

# The profile, with the freshly built installer in it.
cp -a "${here}/iso" "${work}/profile"
# LXCUI_GO_TAGS=vmtest makes a test image that skips the Cloudflare token
# check, for VM installs with dummy secrets; release images never set it.
(cd "${here}" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags "${LXCUI_GO_TAGS:-}" \
	-ldflags "-s -w -X main.version=${version} -X main.isoLabel=${label}" \
	-o "${work}/profile/airootfs/usr/local/bin/lxcui-install" ./cmd/lxcui-install)
for name in lxcui-validate lxcui-mirrors lxcui-pqc; do
	ln -sf lxcui-install "${work}/profile/airootfs/usr/local/bin/${name}"
done

mkarchiso -v -w "${work}/work" -o "${work}/iso" "${work}/profile"
iso="$(ls "${work}"/iso/*.iso)"

"${here}/scripts/add-cidata.sh" "${iso}" "${out}/lxcui-${version}-x86_64.iso"
# The same lxcui-install, for the installed system's distro tools updates.
install -m 0755 "${work}/profile/airootfs/usr/local/bin/lxcui-install" "${out}/lxcui-install_linux_amd64"
(cd "${out}" && sha256sum "lxcui-${version}-x86_64.iso" >"lxcui-${version}-x86_64.iso.sha256")
echo "build-iso: ${out}/lxcui-${version}-x86_64.iso"
