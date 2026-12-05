# Building and testing on the build machine

Everything heavy runs on a dedicated build machine or in CI, never on a small
machine. The build machine needs Arch Linux (or any Linux with Docker),
about 8 GiB of RAM, 40 GiB of free disk and KVM for VM tests.

## 1. The ISO

```sh
sudo scripts/build-iso.sh out/            # on Arch: pacman -S archiso go libisoburn dosfstools mtools
scripts/build-iso.sh --docker out/        # anywhere with docker
```

The result is `out/lxcui-YYYY.MM.DD-x86_64.iso` with a CIDATA partition
appended. CI builds the same image every month (`.github/workflows/iso.yml`)
and signs `SHA256SUMS` once the `LXCUI_RELEASE_SIGNING_KEY` secret is added
to this repository (the same key LXC UI releases use).

## 2. A VM install

```sh
qemu-img create -f qcow2 disk.qcow2 80G
# UEFI with a TPM and Secure Boot in setup mode:
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm/sock &
qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 \
  -machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.4m.fd \
  -chardev socket,id=chrtpm,path=tpm/sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
  -drive file=disk.qcow2,if=virtio -cdrom out/lxcui-*.iso \
  -drive file=seed.iso,media=cdrom \
  -nic user,model=virtio -serial mon:stdio
```

`seed.iso` is a NoCloud seed with your answers:
`xorriso -as mkisofs -V CIDATA -J -r -o seed.iso user-data meta-data` (an empty
`meta-data` file is enough). A VM disk is smaller than a real one; the disk
rules need 64 GiB or more.

Things worth watching on the first runs:

- Validate passes, then the install runs to the reboot without a prompt.
- First boot: TPM unlock, then `journalctl -u lxcui-firstboot` ends with
  "Console live", and `lxc-uictl verify` and `lxcui-pqc` pass.
- Without a TPM (drop the tpm lines): the initramfs answers on port 22 with
  `ssh -o KexAlgorithms=mlkem768x25519-sha256 root@VM` from OpenSSH 10.6 and
  asks for the passphrase.
- Rollback: `lxcui-update set arch=on`, break something `verify` checks, run
  `lxcui-update run` and confirm it undoes the run and pauses.

## 3. The ML-DSA kernel

```sh
scripts/build-kernel.sh out/kernel        # as a normal user; pacman -S devtools base-devel
```

It writes the `linux-lxcui` packages and `build-measurement.txt` with the
wall time and peak memory. That number decides whether small machines can
rebuild their own kernel after each kernel update, or whether signed kernel
packages should come from the build machine instead.

## Open items

| Item | State |
|---|---|
| ISO build | Works in CI: run 47566939038 on 2026-12-05 built lxcui-2026.12.05-x86_64.iso (1.03 GB) with a 32 MiB CIDATA FAT partition, and signed SHA256SUMS (both signatures checked again with OpenSSL 3.5.5). |
| VM install | Not run yet; needs a machine with KVM. The initramfs SSH hook is the part most likely to need fixes. |
| ML-DSA kernel | Builds in GitHub Actions (`kernel.yml`): run 47571338239 on 2026-12-05 built linux-lxcui 7.3.7.arch1-1 in 91 minutes on a 4 vCPU, 16 GB runner, peak process memory 3.1 GB, 6573 modules, each signed with ML-DSA-87 (checked in a module's PKCS#7 signature), MODULE_SIG_FORCE on, no signing key in the headers package. How installs get it is still to be decided; the installer installs Arch's stock `linux` until then. |
| LXC UI v0.3.0 | Released 2026-12-05 and live on https://sleek-inc.github.io/lxc-ui/. The installer fetches the newest release (never older than v0.3.0; `-lxc-ui v0.3.0` pins one). Verified from a home connection with the hybrid-only client on 2026-12-05: both signatures, the release line, every asset for amd64 and arm64, and the 13 kit files (`LXCUI_LIVE_NET=1 go test -run TestLive ./internal/release`). |
| Distro tools auto-update | The switch exists; signed distro tool releases are not published yet, so it reports and skips. |
| ISO signing | Set up 2026-12-05: the `iso` environment (main only) holds LXCUI_RELEASE_SIGNING_KEY, the LXC UI release key pair (fingerprint e19ac144155558a3adb329faaf2143ae). |

## Choices made while building

These follow the design; each is easy to change.

- **Secure Boot keys.** With a TPM, sbctl enrolls the owner's keys plus the
  option ROM hashes from the TPM event log, so no Microsoft-signed bootloader
  is trusted. Without a TPM there is no event log, so Microsoft's keys are
  kept to avoid bricking machines whose graphics or network firmware is
  Microsoft-signed. No shim is used either way.
- **TPM binding.** The install binds the disk to the signed PCR 11 policy
  only, because PCR 7 changes once the new Secure Boot keys take effect.
  First boot adds PCR 7. With a TPM PIN, first boot would need the PIN, so
  that binding stays PCR 11 plus the PIN.
- **Passphrase length.** At least 12 characters.
- **Mirror ranking.** Mirrors are ranked by the measured time of the probe
  request, since archlinux.org's mirror scores are only on a classical host.
- **Incus pool.** LXC UI's preseed with the btrfs driver instead of dir.

## Signing key

The monthly ISO workflow signs `SHA256SUMS` with LXC UI's release key pair
(ML-DSA-87 + Ed25519), through LXC UI's own `releasetool sign`, which refuses
any key other than the one built into lxc-uictl. The secret holds the key in
its text form, `lxc-ui-release-key-v1 <base64 of both 32-byte seeds>`, and
lives in an `iso` environment limited to `main`:

```sh
gh api -X PUT repos/sleek-inc/lxc-ui-distro/environments/iso \
  -F 'deployment_branch_policy[protected_branches]=false' \
  -F 'deployment_branch_policy[custom_branch_policies]=true'
gh api -X POST repos/sleek-inc/lxc-ui-distro/environments/iso/deployment-branch-policies \
  -f name=main -f type=branch
gh secret set LXCUI_RELEASE_SIGNING_KEY --env iso -R sleek-inc/lxc-ui-distro \
  <~/.config/lxc-ui-release/signing-key
```

Then move the key file to offline backup. A new key pair is made with
`go run ./internal/release/releasetool keygen DIR` in the lxc-ui repository,
following its key rotation rules.
