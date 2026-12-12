# LXC UI OS

LXC UI OS is based on Arch Linux. It is one image that installs [LXC UI](https://github.com/sleek-inc/lxc-ui)
on bare metal or a VM, with post-quantum hybrid key exchange enforced on every
network path the system owns.

One ISO serves both uses:

- **Home lab**: flash it to a USB stick, drop an answers file into the stick's
  `CIDATA` partition, boot the box, walk away.
- **Public ISO**: attach it to any VM. Answers come from the provider's
  cloud-init user-data or a NoCloud seed disk. With no answers at all, the
  installer asks at the console.

The ISO carries only the installer, the validator, the mirror probe, the PQC
policy and the release keys. Incus, Tailscale, cloudflared and OpenSSH come
from Arch's official repositories through mirrors that pass a hybrid
`X25519MLKEM768` handshake; LXC UI comes from its signed release. Installing
therefore needs a network.

The official LXC UI website is **[lxc-ui.sleek-inc.app](https://lxc-ui.sleek-inc.app)**. LXC UI OS has its pages and docs there, at [lxc-ui.sleek-inc.app/os](https://lxc-ui.sleek-inc.app/os/).

## Download and verify

One command downloads the latest ISO into the current folder and checks it:

```sh
curl -fsSL https://sleek-inc.github.io/lxc-ui-distro/get.sh | bash
```

If the ISO of the latest release is already in the folder, it is not
downloaded again, only checked. `get.sh` is
[scripts/verify-iso.sh](scripts/verify-iso.sh). Every release on the
[releases page](https://github.com/sleek-inc/lxc-ui-distro/releases) also
carries it: with the ISO, `SHA256SUMS` and both `.sig` files in one folder,
`bash verify-iso.sh lxcui-vX.Y.Z-x86_64.iso` checks that ISO.

With OpenSSL 3.5 or newer it checks the whole chain: the offline root key
(built into the script) signs the release keyring with SLH-DSA-SHA2-256s and
Ed25519; the keyring lists the release key; the release key signs
`SHA256SUMS` with ML-DSA-87 and Ed25519; `SHA256SUMS` names the release and
lists the ISO. The root fingerprint is

    42792a8affe7fc31d48d841640c15ab9

and is the same in [LXC UI](https://github.com/sleek-inc/lxc-ui). The keyring
is published at https://sleek-inc.github.io/lxc-ui/keyring/.

## What is here

One Go binary, `lxcui-install`, does every step. It is also installed as
`lxcui-validate`, `lxcui-firstboot`, `lxcui-update`, `lxcui-mirrors`,
`lxcui-keyring` and `lxcui-pqc`. Each release publishes it, signed, on
GitHub Pages, where the opt-in distro tools update fetches it.

| Step | Code |
|---|---|
| Answers from cloud-init, then CIDATA, then the console; one schema | `internal/answers`, [docs/answers.md](docs/answers.md) |
| Check an answers file on Linux, macOS or Windows before the stick boots | `cmd/lxcui-check` |
| Validate, fail closed, before any disk is touched | `internal/validate`, `internal/sshkey`, `internal/hw`, `internal/netcheck`, `internal/cloudflare` |
| Mirrors that pass a hybrid `X25519MLKEM768` handshake | `internal/mirrors`, `internal/pqtls` |
| Disk rules; GPT, ESP, LUKS2 (argon2id), btrfs subvolumes | `internal/disk` |
| PQ policy: openssl.cnf, sshd and ssh drop-ins, resolved, sudo | `internal/sysconf` |
| Signed LXC UI download (ML-DSA-87 + Ed25519, release line) | `internal/release` |
| UKI, systemd-boot, sbctl, TPM2 or PQ early-boot SSH unlock | `internal/boot` |
| Install pipeline | `internal/install` |
| First boot: Incus, edge, Tailscale, kit, first tenant, verify, PQC checks | `internal/firstboot`, `internal/pqc` |
| Opt-in updates with snapshot and rollback | `internal/update`, `internal/kernel`, `internal/tools` |
| Live ISO and build scripts | `iso/`, `scripts/` |

## Status

Every step is written and unit-tested; the policy files are tested against
real Arch packages in CI. CI builds the ML-DSA kernel whenever Arch releases
a new linux, and builds and signs each release. Unattended VM installs, with
and without a TPM, run through first boot with a real Cloudflare token. See
[docs/building.md](docs/building.md).

## Releasing

A release is a commit to main that changes `VERSION` (`vMAJOR.MINOR.PATCH`,
newer than the last). The release workflow builds the ISO and
`lxcui-install` from that commit, signs `SHA256SUMS` with the release key,
checks it with the keys built into the checkout, publishes `lxcui-install` on
GitHub Pages and creates the GitHub release and its tag.

## Building

Go 1.27 or newer.

```sh
go test ./...
CGO_ENABLED=0 go build -trimpath -o bin/lxcui-install ./cmd/lxcui-install
```

The ISO and the ML-DSA-signed kernel are built on a dedicated build machine or
in CI, never on a small machine: see [docs/building.md](docs/building.md).

## License

MIT
