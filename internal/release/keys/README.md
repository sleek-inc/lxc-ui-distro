# Release public keys

The installer trusts LXC UI releases (and, later, the distro's own signed
tools) only when `SHA256SUMS` carries valid signatures from both keys here:

- `release-mldsa87.pub`: raw ML-DSA-87 public key, 2592 bytes (FIPS 204).
- `release-ed25519.pub`: raw Ed25519 public key, 32 bytes.

They are the same keys lxc-uictl embeds. The copies published on
https://sleek-inc.github.io/lxc-ui/keys/ are for reference only; trust comes
from these embedded copies. Until both files are committed, every release
download fails closed.
