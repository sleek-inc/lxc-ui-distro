# Release public keys

The installer trusts LXC UI releases (and, later, the distro's own signed
tools) only when `SHA256SUMS` carries valid signatures from both keys here:

- `release-mldsa87.pub`: raw ML-DSA-87 public key, 2592 bytes (FIPS 204).
- `release-ed25519.pub`: raw Ed25519 public key, 32 bytes.

They are the same keys lxc-uictl embeds (sleek-inc/lxc-ui,
`internal/release/keys/`). Key pair fingerprint, the first 16 bytes of
SHA-256 over the ML-DSA key followed by the Ed25519 key:

    e19ac144155558a3adb329faaf2143ae

    cat release-mldsa87.pub release-ed25519.pub | sha256sum | cut -c1-32
 The copies published on
https://sleek-inc.github.io/lxc-ui/keys/ are for reference only; trust comes
from these embedded copies. A build without both files fails closed on
every release download.

## The offline root

The root was made offline on 2026-12-09 (sleek-inc/lxc-ui,
`docs/root-key.md`, `scripts/root-first.sh`). Root fingerprint, the first
16 bytes of SHA-256 over the SLH-DSA key followed by the Ed25519 key:

    42792a8affe7fc31d48d841640c15ab9

Five more public files live here, the same bytes as in LXC UI's
`internal/release/keys/`:

- `root-slhdsa-sha2-256s.pub`, `root-ed25519.pub`: the root, raw (64 and
  32 bytes).
- `KEYRING`, `KEYRING.slhdsa.sig`, `KEYRING.ed25519.sig`: the keyring the
  root signed, listing the release key pairs to trust. Keyring 1 lists
  e19ac144155558a3adb329faaf2143ae.

With them, the installer and updater trust the release keys of the newest
root-signed keyring (built in, kept in `/var/lib/lxc-ui/keyring/`, or from
`https://sleek-inc.github.io/lxc-ui/keyring/`), never a lower serial, and
the two release-key files above serve only builds without a root. SLH-DSA
is checked with the system's OpenSSL. `lxcui-keyring.timer` refreshes the
kept keyring daily, also with updates off, and lxc-uictl reads the same
directory.

