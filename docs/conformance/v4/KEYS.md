# Kernel public keys (v2 — unchanged from v1)

Public keys only. No private key material is in this file or anywhere else
in this pack except as the fixed, declared, test-only seeds in
`generate_fixtures.py` (never used for anything beyond interoperability
testing).

Every fixture in this pack was minted by the same single kernel, derived
from the published test-only seed for the `vaid.example` trust domain
(`0x42` repeated 32 times; see `docs/a2a/v1/vectors/generate_vectors.py:41`
in `solara-associates/vaid` at commit `abafcd9`).

## `vaid.example`

- Algorithm: Ed25519
- Public key (hex, 32 bytes): `2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12`
- JWK (OKP, `x` base64url, unpadded): `{"crv":"Ed25519","kty":"OKP","x":"IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI"}`
- RFC 7638 thumbprint (SHA-256 over the JWK above, member order `crv`,
  `kty`, `x`): `nEArpjG3kYMcxbdzInyGlBEYQUw7RfAfe3Tw1fZvAA0`

Every `kernel_public_key_hex` field in every fixture file in this pack is
this same key, hex-encoded. Every fixture's `kernel_signature` verifies
against it; see `verify_fixtures.py`.
