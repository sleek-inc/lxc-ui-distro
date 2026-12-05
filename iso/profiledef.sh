#!/usr/bin/env bash
# shellcheck disable=SC2034
# archiso profile for the Arch LXC UI distro. The live system carries only the
# installer, the validator, the mirror probe, the PQC policy and the release
# keys (inside lxcui-install). Everything the installed system runs is
# downloaded at install time. Build with scripts/build-iso.sh on an Arch host.

iso_name="lxcui"
iso_label="LXCUI_$(date --date="@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%Y%m)"
iso_publisher="Sleek Inc <https://github.com/sleek-inc/lxc-ui-distro>"
iso_application="Arch LXC UI installer"
iso_version="$(date --date="@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%Y.%m.%d)"
install_dir="arch"
buildmodes=('iso')
bootmodes=('bios.syslinux' 'uefi.systemd-boot')
pacman_conf="pacman.conf"
airootfs_image_type="squashfs"
airootfs_image_tool_options=('-comp' 'zstd' '-Xcompression-level' '19' '-b' '1M')
file_permissions=(
  ["/etc/shadow"]="0:0:400"
  ["/root"]="0:0:750"
  ["/usr/local/bin/lxcui-install"]="0:0:755"
  ["/usr/local/bin/lxcui-cidata"]="0:0:755"
)
