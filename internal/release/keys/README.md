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
