#!/usr/bin/env bash
# Builds the distro's fixed Arch packages, one per folder under packaging/,
# with makepkg in a fresh archlinux container. Each PKGBUILD is Arch's own
# with an upstream patch applied and a sub-release (pkgrel 1.1), so pacman
# moves to Arch's next release, which will carry the fix, on its own.
# check() runs the package's test suite and a failure stops the build.
#
#   scripts/build-packages.sh OUTDIR
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
out="$(mkdir -p "$1" && cd "$1" && pwd)"

for dir in "${here}"/packaging/*/; do
	[[ -f "${dir}PKGBUILD" ]] || continue
	name="$(basename "${dir}")"
	echo "build-packages: ${name}"
	docker run --rm -v "${dir}:/pkg:ro" -v "${out}:/out" archlinux:latest bash -euo pipefail -c '
		pacman -Syu --noconfirm --needed base-devel git sudo >/dev/null
		useradd -m builder
		echo "builder ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/builder
		cp -r /pkg /home/builder/pkg
		chown -R builder /home/builder/pkg
		# --syncdeps installs depends and makedepends from the mirrors; the
		# sums in the PKGBUILD pin the source tag and both patches.
		su builder -c "cd /home/builder/pkg && makepkg --syncdeps --noconfirm --cleanbuild"
		# Arch makepkg.conf also makes a -debug package; only the package ships.
		rm -f /home/builder/pkg/*-debug-*.pkg.tar.zst
		cp /home/builder/pkg/*.pkg.tar.zst /out/
		chmod 0644 /out/*.pkg.tar.zst
	'
done
ls -l "${out}"/*.pkg.tar.zst
