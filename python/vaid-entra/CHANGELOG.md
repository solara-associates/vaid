# Changelog

## 0.1.0

Initial release - the Microsoft Entra ID adapter for the VAID standard
(session s1026/s1030).

- `vaid_entra.entra_token`: verify a presented Entra OIDC ID token against
  a caller-supplied JWKS (signature, issuer, audience, expiry, tenant).
- `vaid_entra.mint.EntraMint`: mint a root VAID over a verified Entra
  identity, bound by reference, through the unmodified `vaid_mint` BYO-key
  root-mint path.
- `vaid_entra.exchange.exchange_for_entra`: exchange a verified VAID chain
  for a genuine Entra access token via Workload Identity Federation, wrapping
  `vaid_jwt_bridge.exchange()` unmodified.
- Packaged conformance check (`vaid-entra-conformance`).
- `entra-proof/` (session s1141, not shipped in the wheel): a live proof
  against a real Entra tenant, mirroring `vaid-spiffe/spire-proof/`. The
  inbound leg runs today; the outbound leg's harness is built and runs once
  a publicly reachable `vaid_jwt_bridge` deployment exists (see
  `entra-proof/README.md`).
