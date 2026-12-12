#!/usr/bin/env bash
# Appends a 32 MiB FAT partition labelled CIDATA to a hybrid archiso image.
# Written to a USB stick, the image then has a partition any laptop can
# mount, where the answers file goes as "user-data". cloud-init's NoCloud
# source and lxcui-install both look for that label. The boot setup is
# replayed unchanged.
#
#   scripts/add-cidata.sh IN.iso OUT.iso
set -euo pipefail

in="$1" out="$2"
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

img="${tmp}/cidata.img"
mkfs.fat -C -n CIDATA "${img}" $((32 * 1024)) >/dev/null
cat >"${tmp}/README.txt" <<'TXT'
LXC UI OS installer: answers partition.

Put your answers here in a file named user-data, starting with the line
#cloud-config. With a user-data file present the install runs unattended;
without one, the installer asks at the console.

user-data.example shows every field. After the install the installer removes
the Cloudflare token, the Tailscale key and the disk passphrase from
user-data, and writes the new system's public SSH host keys here
(ssh-host-key.pub), so you can pin them before you first connect.
TXT
mcopy -i "${img}" "${tmp}/README.txt" ::README.txt
mcopy -i "${img}" "${here}/examples/user-data" ::user-data.example

xorriso -indev "${in}" -outdev "${out}" \
	-boot_image any replay \
	-append_partition 3 0x0c "${img}" \
	-commit
