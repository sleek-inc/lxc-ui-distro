#!/usr/bin/env bash
# shellcheck disable=SC2016 # sed scripts edit the PKGBUILD literally
# Builds linux-lxcui: Arch's own linux package, rebuilt so that every module
# is signed with ML-DSA-87 by a throwaway key made for this build, and the
# kernel refuses unsigned modules. No out-of-tree (DKMS) modules exist on the
# system, so nothing else needs the key, and the private key is shredded
# when the build ends.
#
# Heavy: a full kernel build. Run it on the build machine or in CI
# (.github/workflows/kernel.yml), never on a small machine. It prints how long the build took and its peak memory, which is
# the measurement still owed for deciding whether small machines can rebuild
# their own kernel after each update.
#
#   scripts/build-kernel.sh [OUTDIR]      on an Arch host, as a normal user
#                                         with base-devel installed
#
# LXCUI_KERNEL_VERSION=7.3.7.arch1-1 builds that release of Arch's linux
# package (its git tag) instead of the newest commit, which may be one that
# is still in testing. CI sets it to the version in core.
set -euo pipefail

out="$(realpath -m "${1:-$PWD/out/kernel}")"
work="$(mktemp -d "${LXCUI_KERNEL_WORK:-/var/tmp}/linux-lxcui.XXXXXX")"
trap 'find "${work}" -name "signing_key.pem" -exec shred -u {} + 2>/dev/null; rm -rf "${work}"' EXIT
mkdir -p "${out}"

[[ "$(id -u)" -ne 0 ]] || { echo "build-kernel: makepkg refuses to run as root" >&2; exit 1; }
for tool in pkgctl makepkg updpkgsums; do
	command -v "${tool}" >/dev/null || { echo "build-kernel: ${tool} is missing (pacman -S devtools base-devel pacman-contrib)" >&2; exit 1; }
done

cd "${work}"
if [[ -n "${LXCUI_KERNEL_VERSION:-}" ]]; then
	pkgctl repo clone --protocol=https --switch="${LXCUI_KERNEL_VERSION}" linux
else
	pkgctl repo clone --protocol=https linux
fi
cd linux

# Rename the package so it installs beside, not over, Arch's linux, and
# leave out the HTML documentation package, which needs TeX and adds an
# hour of build time for nothing the server uses.
sed -i 's/^pkgbase=linux$/pkgbase=linux-lxcui/' PKGBUILD
sed -i '/make htmldocs/d; /local pid_docs=/d; /wait \$pid_docs/d; /"\$pkgbase-docs"/d' PKGBUILD
sed -i '/^  # htmldocs$/d; /^  graphviz$/d; /^  imagemagick$/d; /^  python-sphinx$/d; /^  python-yaml$/d; /^  texlive-latexextra$/d' PKGBUILD

# Module signing: ML-DSA-87, forced, every module signed at build time.
# CONFIG_MODULE_SIG_KEY stays at its default, certs/signing_key.pem, which
# the kernel build generates fresh (with OpenSSL 3.5 or newer) when it is
# absent, as Arch's own builds do. ML-DSA verification must be built in,
# since the module that would provide it would itself need verifying.
sed -i \
	-e 's/^CONFIG_MODULE_SIG_KEY_TYPE_ECDSA=y$/# CONFIG_MODULE_SIG_KEY_TYPE_ECDSA is not set/' \
	-e 's/^# CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_87 is not set$/CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_87=y/' \
	-e 's/^# CONFIG_MODULE_SIG_FORCE is not set$/CONFIG_MODULE_SIG_FORCE=y/' \
	-e 's/^CONFIG_CRYPTO_MLDSA=m$/CONFIG_CRYPTO_MLDSA=y/' \
	-e 's/^# CONFIG_SECURITY_LOCKDOWN_LSM_EARLY is not set$/CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y/' \
	config.x86_64
for want in CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_87=y CONFIG_MODULE_SIG_FORCE=y CONFIG_CRYPTO_MLDSA=y CONFIG_MODULE_SIG_ALL=y; do
	grep -qx "${want}" config.x86_64 || { echo "build-kernel: could not set ${want}" >&2; exit 1; }
done
# prepare() runs olddefconfig; fail the build if it dropped a setting.
sed -i 's/^  make olddefconfig$/  make olddefconfig\n  for o in MODULE_SIG_KEY_TYPE_MLDSA_87 MODULE_SIG_FORCE CRYPTO_MLDSA; do grep -qx "CONFIG_${o}=y" .config || { echo "olddefconfig dropped CONFIG_${o}" >\&2; return 1; }; done/' PKGBUILD
# The checksum of config.x86_64 changed; makepkg must not reject it.
updpkgsums

# The kernel sources are verified against the signing keys the PKGBUILD
# names (Linus Torvalds, Greg Kroah-Hartman, Arch's kernel maintainer).
# shellcheck disable=SC1091,SC2154
keys="$(source PKGBUILD && printf '%s\n' "${validpgpkeys[@]}")"
for k in ${keys}; do
	gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "${k}" ||
		gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "${k}"
done

# makepkg builds with one job unless told otherwise (MAKEFLAGS is commented
# out in Arch's makepkg.conf).
MAKEFLAGS="-j$(nproc)"
export MAKEFLAGS

start=$(date +%s)
/usr/bin/time -v -o "${work}/time.txt" makepkg --syncdeps --noconfirm
end=$(date +%s)

cp -v ./*.pkg.tar.zst "${out}/"
grep -E 'Maximum resident set size|Elapsed \(wall clock\)' "${work}/time.txt" | tee "${out}/build-measurement.txt"
printf 'Build took %d minutes on %d CPUs with %s of RAM.\n' $(((end - start) / 60)) "$(nproc)" \
	"$(free -h | awk '/^Mem:/ {print $2}')" | tee -a "${out}/build-measurement.txt"
