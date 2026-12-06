# Arch LXC UI distro

An Arch Linux image that installs [LXC UI](https://github.com/sleek-inc/lxc-ui)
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

## What is here

One Go binary, `lxcui-install`, does every step. It is also installed as
`lxcui-validate`, `lxcui-firstboot`, `lxcui-update`, `lxcui-mirrors` and
`lxcui-pqc`.

| Step | Code |
|---|---|
| Answers from cloud-init, then CIDATA, then the console; one schema | `internal/answers`, [docs/answers.md](docs/answers.md) |
| Validate, fail closed, before any disk is touched | `internal/validate`, `internal/sshkey`, `internal/hw`, `internal/netcheck`, `internal/cloudflare` |
| Mirrors that pass a hybrid `X25519MLKEM768` handshake | `internal/mirrors`, `internal/pqtls` |
| Disk rules; GPT, ESP, LUKS2 (argon2id), btrfs subvolumes | `internal/disk` |
| PQ policy: openssl.cnf, sshd and ssh drop-ins, resolved, sudo | `internal/sysconf` |
| Signed LXC UI download (ML-DSA-87 + Ed25519, release line) | `internal/release` |
| UKI, systemd-boot, sbctl, TPM2 or PQ early-boot SSH unlock | `internal/boot` |
| Install pipeline | `internal/install` |
| First boot: Incus, edge, Tailscale, kit, verify, PQC checks | `internal/firstboot`, `internal/pqc` |
| Opt-in updates with snapshot and rollback | `internal/update` |
| Live ISO and build scripts | `iso/`, `scripts/` |

## Status

Every step is written and unit-tested; the policy files are tested against
real Arch packages in CI. CI builds and signs the ISO monthly and the ML-DSA
kernel whenever Arch releases a new linux. Unattended VM installs, with and
without a TPM, run to first boot, which stops at the Cloudflare step when
given a dummy token. See [docs/building.md](docs/building.md) for what is
still open.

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
