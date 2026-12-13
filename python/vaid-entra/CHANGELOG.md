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
