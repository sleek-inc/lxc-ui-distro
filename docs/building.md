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
rules need 32 GB or more (as drives are sold; 29.8 GiB).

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

Installs run `linux-lxcui`: Arch's own linux package, rebuilt so every
module is signed with ML-DSA-87 by a throwaway key made for that build, and
the kernel refuses unsigned modules. Arch's stock `linux` is not installed.

CI builds and publishes it (`.github/workflows/kernel.yml`). Every six hours
it compares the `linux` release in Arch's core repository with the published
build; when they differ it builds that exact release (its git tag, never a
testing commit), writes `SHA256SUMS` with a release line, signs it with the
release key pair through LXC UI's `releasetool`, and deploys it to GitHub
Pages:

```
https://sleek-inc.github.io/lxc-ui-distro/kernel/latest                 newest tag
https://sleek-inc.github.io/lxc-ui-distro/kernel/<tag>/SHA256SUMS{,.mldsa87.sig,.ed25519.sig}
https://sleek-inc.github.io/lxc-ui-distro/kernel/<tag>/linux-lxcui-<pkgver>-<pkgrel>-x86_64.pkg.tar.zst
```

Tags are build times in UTC, `vYYYYMMDD.HHMM.0`. The installer downloads the
newest build over hybrid-only TLS before it touches the disk, checks both
signatures, the release line and the package digest (`internal/kernel`),
then installs it with `pacman -U`. The package has no OpenPGP signature;
pacman's default `LocalFileSigLevel = Optional` accepts it, so the ML-DSA
manifest is the check that counts. The installed system records the tag in
`/var/lib/lxcui/kernel-tag`; with the Arch update switch on, `lxcui-update
run` installs a newer build the same way and refuses an older one. `pacman
-Syu` leaves the kernel alone, since it is in no repository.

Only the kernel package is published: nothing builds out-of-tree modules, so
the headers are not needed. A build is about 180 MB, well under Pages' 1 GB
site limit; Pages' soft bandwidth limit is 100 GB a month.

To build one by hand:

```sh
scripts/build-kernel.sh out/kernel        # as a normal user; pacman -S devtools base-devel pacman-contrib
LXCUI_KERNEL_VERSION=7.3.7.arch1-1 scripts/build-kernel.sh out/kernel   # one exact release
```

## Open items

| Item | State |
|---|---|
| ISO build | Works in CI: run 47566939038 on 2026-12-05 built lxcui-2026.12.05-x86_64.iso (1.03 GB) with a 32 MiB CIDATA FAT partition, and signed SHA256SUMS (both signatures checked again with OpenSSL 3.5.5). |
| VM install | First runs on 2026-12-06 (KVM, OVMF with Secure Boot in setup mode, swtpm). With a vTPM the unattended install runs to the end, Secure Boot ends up on with the machine's own keys (the live stick is then refused), the TPM unlocks the disk, and first boot passes Incus, app and firewall, then stops at edge on the dummy Cloudflare token. On 2026-12-06 a run with a real Cloudflare token and Tailscale key (signed CI ISO from b8b2caa) completed first boot: tunnel over post-quantum QUIC, console behind Access, Tailscale 1.106.4 with SSH and the web client off, LXC UI verify 19/19, lxcui-pqc all ok. The one-time key lets first boot add PCR 7, then is removed, and the next boot unlocks with the TPM and no prompt. A full first boot needs a real token. Without a TPM the install also runs to the end, Secure Boot is on (Microsoft keys kept), and the disk unlocks at the console or over early-boot SSH: a classical client is refused ("no matching key exchange method"), an OpenSSH 10.6 client gets mlkem768x25519-sha256 with the ssh-mldsa44-ed25519 host key and answers the passphrase prompt. First boot then stops at edge the same way. Test images: `LXCUI_GO_TAGS=vmtest scripts/build-iso.sh`, which skips only the token check and runs only in a VM. |
| ML-DSA kernel | Builds in GitHub Actions (`kernel.yml`): run 47571338239 on 2026-12-05 built linux-lxcui 7.3.7.arch1-1 in 91 minutes on a 4 vCPU, 16 GB runner, peak process memory 3.1 GB, 6573 modules, each signed with ML-DSA-87 (checked in a module's PKCS#7 signature), MODULE_SIG_FORCE on, no signing key in the headers package. Installs get it from GitHub Pages, signed (section 3). First published build: v20261206.0706.0, linux-lxcui 7.3.6.arch1-2 (run 47613612050); a hands-off VM install from main's ISO installed it, booted it with MODULE_SIG_FORCE and sig_enforce on and the kernel untainted, and modules carry ML-DSA-87 signatures. |
| LXC UI v0.3.0 | Released 2026-12-05 and live on https://sleek-inc.github.io/lxc-ui/. The installer fetches the newest release (never older than v0.3.0; `-lxc-ui v0.3.0` pins one). Verified from a home connection with the hybrid-only client on 2026-12-05: both signatures, the release line, every asset for amd64 and arm64, and the 13 kit files (`LXCUI_LIVE_NET=1 go test -run TestLive ./internal/release`). |
| Distro tools auto-update | Works since v0.1.0. On 2026-12-09 a VM installed from a release candidate updated itself to v0.1.0 from Pages (both signatures, release line, the new binary printed v0.1.0 before it replaced the old one); a failed verify then rolled the whole run back and paused updates, and `lxcui-update resume` cleared the pause. |
| Distro release v0.1.0 | Released 2026-12-09 by `release.yml` (run 48291892296, tag at 6373bc2): https://github.com/sleek-inc/lxc-ui-distro/releases/tag/v0.1.0 with the ISO (1,032,192,000 bytes), lxcui-install_linux_amd64, SHA256SUMS signed ML-DSA-87 + Ed25519 and verify-iso.sh. `bash verify-iso.sh lxcui-v0.1.0-x86_64.iso` returned OK on the build machine and refused a tampered ISO and tampered sums. Four VM installs from release candidates that day found 5 bugs, all fixed before the release: pacman 7's DownloadUser could not read a 0700 temp db, agetty cut installer output on serial, the recovery key reached serial (now tty1 only), the install log (now /var/log/lxcui-install.log, 0600), and the release binary's name. Not yet run on v0.1.0: first boot through Cloudflare, since the test token expired 2026-12-08. |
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
- **Incus pool.** LXC UI's preseed with the btrfs driver instead of dir, on the `@incus` subvolume (`source: /var/lib/incus/storage-pools/default`), so it shares the disk instead of sitting in a fixed-size loop file.

## Fixed packages

When an Arch package update breaks LXC UI and the fix is known but not yet in
Arch, the distro ships a fixed build of that one package with its release:

- `packaging/<name>/` holds Arch's PKGBUILD with a `.1` sub-release (for
  cowsql: `1.15.9-1.1`) and the patches. `scripts/build-packages.sh OUT`
  builds every one in a clean `archlinux` container, tests included.
- `internal/pkgcheck` lists the breakage (`Broken`) with the fixed file's name
  (`Fix`). `release.yml` builds the packages, refuses to release if a listed
  file is missing, and puts them in the signed `SHA256SUMS`, on Pages and on
  the GitHub release.
- The installer and `lxcui-update` install the fixed package only while the
  mirrors offer the broken pair (for cowsql: sqlite 3.55 or newer with cowsql
  1.15.9-1 or older). They fetch it from the release, check both signatures,
  the release line and its sum, then `pacman -U` it right after the Arch
  packages. A breakage without a `Fix` still stops the install before the
  disk and holds Arch updates.
- After an Arch run that changed any package, `lxcui-update` restarts
  `incus.service` before verify, since a running incusd keeps the sqlite and
  cowsql it started with. Verify then checks the new libraries, and an Incus
  that already crashed on the broken pair starts again on the fixed one.
- pacman orders `1.15.9-1 < 1.15.9-1.1 < 1.15.9-2`, so the fixed build stays
  until Arch ships its own next build, which then replaces it in a normal
  update. Remove the `Broken` entry and the packaging folder once Arch's fix
  is out.

Current fixed package: cowsql 1.15.9-1.1, with the upstream fix proposed in
https://github.com/cowsql/cowsql/pull/50 (Incus aborts at startup with
sqlite 3.55: `vfsWalWrite` expected the WAL frame header before the page).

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

Which release keys are trusted is set by the keyring that LXC UI's offline
root signs (SLH-DSA-SHA2-256s + Ed25519; sleek-inc/lxc-ui
`docs/root-key.md`). Its five public files go into
`internal/release/keys/` here as well as in lxc-ui; see the README there.
