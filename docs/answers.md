# Install answers

Every input the installer needs is a field in one schema. All fields live under
the top-level `lxcui:` key of a `#cloud-config` document. Nothing else in the
document is read: users, SSH keys and scripts that a cloud provider adds to
user-data never reach the installed system.

## Where answers come from

Each field is taken from the first source that has it:

1. **cloud-init**: the cloud-config cloud-init assembled for this instance
   (`/var/lib/cloud/instance/cloud-config.txt`), from provider metadata or a
   NoCloud seed disk. On the live ISO cloud-init runs with every module turned
   off, so fetching user-data is all it does.
2. **CIDATA**: `user-data` on the stick's writable FAT partition labelled
   `CIDATA` (mounted at `/run/lxcui/cidata`).
3. **prompt**: the console.

Fields in a group (`network.*`, `updates.*`) come together from one source, so
a static network is never assembled from two files.

## Unattended or interactive

If any source holds an `lxcui:` block, the install is **unattended**: it never
falls back to a prompt. A required field that is missing, or a value that is
present and wrong, stops the install at Validate with nothing written. The one
exception is a secret written as `prompt`, which is asked at the console.

With no `lxcui:` block anywhere, the install is **interactive**: every
required field is asked, in the order below, and a value that fails its check
is asked again.

## Fields

| Field | Required | Default | Notes |
|---|---|---|---|
| `console.hostname` | yes | | Lowercase DNS name in a Cloudflare zone, with no record yet. |
| `console.admin_email` | yes | | Allowed through Cloudflare Access, and made the console's first tenant at first boot. Needs a letter or digit before the `@`: LXC UI names the project after it. Add more people later with `lxc-uictl tenant add`. |
| `console.cloudflare_token` | yes | | Secret. Used once at first boot; wiped from CIDATA after it is sealed. |
| `hostname` | yes | | Machine hostname, one RFC 1123 label. |
| `admin.user` | yes | | `^[a-z][a-z0-9_-]{0,31}$`; not `root`, `lxcui`, `cloudflared` or a package account. No password key is accepted. |
| `admin.ssh_authorized_keys` | yes | | List. Every key must parse as `ssh-mldsa44-ed25519`; one bad key rejects the whole config. |
| `tailscale.auth_key` | yes | | Secret. Tagged and not ephemeral, so key expiry starts disabled. |
| `disk` | | `auto` | `auto` or `/dev/disk/by-id/…`. `auto` needs exactly one eligible disk. |
| `luks_passphrase` | | `prompt` | Secret. |
| `unlock.tpm_pin` | | none | Secret. Only used when a TPM 2.0 is found. |
| `network.mode` | | `dhcp` | `dhcp` or `static`. |
| `network.interface` | | first wired | |
| `network.address` | static | | CIDR, such as `192.168.1.20/24`. |
| `network.gateway` | static | | |
| `network.dns` | static | | List of addresses. |
| `timezone` | | `UTC` | |
| `updates.arch`, `.tailscale`, `.cloudflared`, `.lxc_ui`, `.distro` | | `off` | `on`/`off`, `true`/`false` or `yes`/`no`. |
| `updates.window` | | `Sun 03:00` | |
| `updates.reboot` | | `never` | `never` or `tpm-only`. |

Unknown keys under `lxcui:` are errors, reported with their line and the known
keys at that level. YAML aliases and duplicate keys are refused.

Secrets are held in a type whose printed form is `(secret)`, so they cannot
reach a log by accident.

## Checking a file

On the installer, or any Linux system with `lxcui-install`:

```sh
lxcui-install answers -cidata /path/to/dir     # reads dir/user-data
```

It prints where each field came from, never a secret, and every problem at
once.

On the computer you prepare the stick on (Linux, macOS or Windows), use
`lxcui-check`, published signed with each release. It runs the installer's
own answer checks: the schema, every field's format, the network fields and
every SSH key, parsed with your ssh-keygen (OpenSSH 10.6 or newer). With
`-cloudflare` it also asks Cloudflare, over hybrid post-quantum TLS, whether
the token can set up the console hostname. Disks, TPM, Secure Boot, mirrors
and UDP 7844 are checked by the installer on the machine itself.

```sh
curl -fsSL https://sleek-inc.github.io/lxc-ui-distro/get.sh | bash -s -- --file lxcui-check_darwin_arm64
./lxcui-check_darwin_arm64 -cloudflare /Volumes/CIDATA/user-data
```

The names are `lxcui-check_<os>_<arch>`, with `os` one of `linux`, `darwin`,
`windows` (with `.exe`) and `arch` one of `amd64`, `arm64`.

## After the install

An install from a stick removes the secrets from its `user-data` and writes
the new system's public SSH host keys beside it: `ssh-host-key.pub` for the
system's sshd and, when the disk unlocks by passphrase, `ssh-host-key-early-boot.pub`
for the early-boot sshd. Pin them in your `known_hosts` before the first
connection, so it is not trust on first use.
