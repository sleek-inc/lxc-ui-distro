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

## Status

Under construction. Built so far:

- `lxcui-install answers`: reads the answers from cloud-init, the CIDATA file
  and the console, with one schema, unknown keys rejected and secrets never
  printed. See [docs/answers.md](docs/answers.md) and
  [examples/user-data](examples/user-data).

## Building

Go 1.27 or newer.

```sh
go test ./...
CGO_ENABLED=0 go build -trimpath -o bin/lxcui-install ./cmd/lxcui-install
```

The ISO and the ML-DSA-signed kernel are built on a dedicated build machine or
in CI, never on a small machine.

## License

MIT
