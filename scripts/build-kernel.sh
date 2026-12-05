#!/usr/bin/env bash
# Builds linux-lxcui: Arch's own linux package, rebuilt so that every module
# is signed with ML-DSA-87 by a throwaway key made for this build, and the
# kernel refuses unsigned modules. No out-of-tree (DKMS) modules exist on the
# system, so nothing else needs the key, and the private key is shredded
# when the build ends.
#
# Heavy: a full kernel build. Run it on the build machine, never on a small
# machine. It prints how long the build took and its peak memory, which is
# the measurement still owed for deciding whether small machines can rebuild
# their own kernel after each update.
#
#   scripts/build-kernel.sh [OUTDIR]      on an Arch host, as a normal user
#                                         with base-devel installed
set -euo pipefail

out="$(realpath -m "${1:-$PWD/out/kernel}")"
work="$(mktemp -d /var/tmp/linux-lxcui.XXXXXX)"
trap 'find "${work}" -name "signing_key.pem" -exec shred -u {} + 2>/dev/null; rm -rf "${work}"' EXIT
mkdir -p "${out}"

[[ "$(id -u)" -ne 0 ]] || { echo "build-kernel: makepkg refuses to run as root" >&2; exit 1; }
for tool in pkgctl makepkg; do
	command -v "${tool}" >/dev/null || { echo "build-kernel: ${tool} is missing (pacman -S devtools base-devel)" >&2; exit 1; }
done

cd "${work}"
pkgctl repo clone --protocol=https linux
cd linux

# Rename the package so it installs beside, not over, Arch's linux.
sed -i 's/^pkgbase=linux$/pkgbase=linux-lxcui/' PKGBUILD

# Module signing: ML-DSA-87, forced, every module signed at build time.
# CONFIG_MODULE_SIG_KEY stays at its default, certs/signing_key.pem, which
# the kernel build generates fresh when it is absent.
cat >>config <<'CFG'
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_MODULE_SIG_ALL=y
# CONFIG_MODULE_SIG_KEY_TYPE_RSA is not set
# CONFIG_MODULE_SIG_KEY_TYPE_ECDSA is not set
CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_87=y
CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y
CFG
# The checksum of config changed; makepkg must not reject it.
updpkgsums

start=$(date +%s)
/usr/bin/time -v makepkg --syncdeps --noconfirm 2>"${work}/time.txt"
end=$(date +%s)

cp -v ./*.pkg.tar.zst "${out}/"
grep -E 'Maximum resident set size|Elapsed \(wall clock\)' "${work}/time.txt" | tee "${out}/build-measurement.txt"
printf 'Build took %d minutes on %d CPUs with %s of RAM.\n' $(((end - start) / 60)) "$(nproc)" \
	"$(free -h | awk '/^Mem:/ {print $2}')" | tee -a "${out}/build-measurement.txt"
