#!/usr/bin/env bash
# Checks the post-quantum policy files against real Arch packages, inside an
# archlinux container: sshd accepts the drop-in and reports the policy as its
# effective settings, ssh-keygen reads an ssh-mldsa44-ed25519 key, and
# OpenSSL with our openssl.cnf completes a handshake with a hybrid mirror and
# refuses a classical one.
#
#   tests/arch-policy.sh              # needs docker and the internet
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
bin="$(mktemp -d)"
trap 'rm -rf "${bin}"' EXIT
CGO_ENABLED=0 go build -trimpath -o "${bin}/sshd-check" ./tests/sshdcheck

docker run --rm -i \
	-v "${here}/internal/sysconf/files:/policy:ro" \
	-v "${bin}:/t:ro" \
	archlinux:latest bash -euo pipefail <<'IN'
pacman -Sy --noconfirm --needed openssh curl >/dev/null
pacman -Q openssh openssl curl
ssh-keygen -q -t mldsa44-ed25519 -N "" -f /etc/ssh/ssh_host_mldsa44-ed25519_key
ssh-keygen -l -f /etc/ssh/ssh_host_mldsa44-ed25519_key.pub | grep -q '(MLDSA44-ED25519)$'
grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /etc/ssh/sshd_config
install -m 0644 /policy/sshd-10-pqc.conf /etc/ssh/sshd_config.d/10-pqc.conf
install -m 0644 /policy/ssh-10-pqc.conf /etc/ssh/ssh_config.d/10-pqc.conf
/usr/bin/sshd -t
/usr/bin/sshd -T | /t/sshd-check
echo "ok  sshd effective settings match the policy"
install -m 0644 /policy/openssl.cnf /etc/ssl/openssl.cnf
curl -fsS --max-time 20 -o /dev/null https://fastly.mirror.pkgbuild.com/lastsync
echo "ok  hybrid mirror accepted"
if curl -fsS --max-time 20 -o /dev/null https://geo.mirror.pkgbuild.com/lastsync 2>/dev/null; then
	echo "FAIL classical-only mirror accepted" >&2
	exit 1
fi
echo "ok  classical-only mirror refused"
IN
