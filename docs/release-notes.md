LXC UI OS @TAG@: one ISO for bare metal and VMs that installs Arch Linux with LXC UI, post-quantum key exchange on every network path the system owns.

The official LXC UI website, with the LXC UI OS docs: https://lxc-ui.sleek-inc.app/os/

## Check the ISO first

One command downloads the latest ISO into the current folder and checks it. An ISO already in the folder is only checked:

```
curl -fsSL https://sleek-inc.github.io/lxc-ui-distro/get.sh | bash
```

To check this release by hand, download the ISO, `SHA256SUMS`, both `.sig` files and `verify-iso.sh` from it into one folder, then run:

```
bash verify-iso.sh lxcui-@TAG@-x86_64.iso
```

It needs OpenSSL 3.5 or newer (macOS: `brew install openssl@3`). It checks the chain from the offline root key to the ISO: the root signs the release keyring with SLH-DSA-SHA2-256s and Ed25519; the keyring lists the release key; the release key signs `SHA256SUMS` with ML-DSA-87 and Ed25519; `SHA256SUMS` names this release and lists the ISO's SHA-256. The root fingerprint it prints must be `42792a8affe7fc31d48d841640c15ab9`, the one in the README. Do not boot an ISO that fails.

## Install

Write the ISO to a USB stick (`dd` or any imager), or attach it to a VM. Answers come from cloud-init or a `user-data` file on the stick's CIDATA partition; without one the installer asks. See [docs/answers.md](https://github.com/sleek-inc/lxc-ui-distro/blob/main/docs/answers.md).

## Prepare the stick with an agent

`lxcui-check_<os>_<arch>` (Linux, macOS and Windows, amd64 and arm64) checks an answers file on the computer you prepare the stick on, with the installer's own checks, before the machine ever boots. `get.sh --file NAME` downloads one and checks it like the ISO. The LXC UI OS plugin for Claude Code, in the [LXC UI repository](https://github.com/sleek-inc/lxc-ui), uses it to write, flash and check the stick for you.

After an install from a stick, its CIDATA partition holds the new system's public SSH host keys (`ssh-host-key.pub`, and `ssh-host-key-early-boot.pub` for the early-boot unlock), so the first SSH connection can be pinned instead of trusted on first use.

## What it does

- Every path the system owns uses hybrid ML-KEM key exchange and refuses classical-only peers: TLS (OpenSSL and LXC UI's Go clients), SSH (OpenSSH 10.6p2 or newer with `ssh-mldsa44-ed25519` keys only), the Cloudflare tunnel (QUIC, post-quantum), package mirrors (only those that pass a hybrid handshake).
- The kernel is built in CI with ML-DSA-87 module signing and refuses unsigned modules.
- LUKS2 disk encryption, unlocked by the TPM when there is one, else by passphrase at the console or over post-quantum early-boot SSH.
- First boot makes `admin_email` the console's first tenant, so it signs in to its own Incus project at once. Add more people with `lxc-uictl tenant add`.
- LXC UI, Tailscale, cloudflared and Incus are fetched and verified at install, not baked in.
- Updates are opt-in, per component, with snapshot and whole-run rollback. `lxcui-install_linux_amd64` in this release is what the distro tools switch installs.

## Fixed packages

Any `.pkg.tar.zst` in this release is a fixed build of one Arch package, listed in the signed `SHA256SUMS`. The installer and the updater install it only while Arch's own build is known to break LXC UI, and Arch's next build replaces it in a normal update. Now: cowsql 1.15.9-1.1, Arch's cowsql with the fix proposed in https://github.com/cowsql/cowsql/pull/50, because Arch's sqlite 3.55 makes Incus abort at startup with cowsql 1.15.9-1.

Known gaps (Secure Boot and TPM are classical, Arch package signatures are GnuPG, Cloudflare Access signs logins with RS256) are listed in the README.
