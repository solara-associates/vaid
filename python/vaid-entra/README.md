# vaid-entra

Microsoft Entra ID adapter for the [VAID standard](https://github.com/solara-associates/vaid):
mint a root VAID over a verified Entra OIDC ID token, and exchange a verified
VAID delegation chain for a genuine Entra access token via Workload Identity
Federation (WIF).

Built the same way `vaid-spiffe` (inbound) and `vaid-jwt-bridge` (outbound)
are built: this package reimplements no cryptographic primitive of its own.
Minting, proof-of-possession, and delegation/attenuation all defer entirely
to `vaid-mint`; the outbound token exchange defers entirely to
`vaid-jwt-bridge`'s chain-verify-then-issue bridge. Entra sits at exactly
two doors - mint-time identity binding, and chain-verify-before-token-issue
- the same two doors SPIFFE and the JWT bridge already sit at.

See `DESIGN-s1026.md` (session s1026, read-only design) for the full design
this package implements, and `docs/SPEC-GAP.md` for the bind-by-reference
decision.

## Scope

**Inbound** (`vaid_entra.mint`): verifies a presented Entra OIDC ID token
against a caller-supplied JWKS - signature, issuer, audience, expiry, and
the configured tenant (`tid` claim) - then runs the unmodified `vaid_mint`
BYO-key root-mint path. The Entra identity (`tid`/`oid`/`appid`) is recorded
in a second audit event (`vaid_minted_with_external_identity`), bound **by
reference** - it is never a field of the signed VAID document itself. A
verifier holding only the VAID bytes cannot recover which Entra identity it
was minted for without trusting the mint's audit trail (same tradeoff
`vaid-spiffe` makes, for the same reason - see `docs/SPEC-GAP.md`).

Single-tenant only: there is no `common`/`organizations` multi-tenant mode.
The caller configures exactly one `expected_issuer` /
`expected_tenant_id`; a token from any other tenant is refused.

The JWKS is caller-supplied, never fetched by this package. Fetch and cache
your Entra tenant's discovery document
(`https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`) with
whatever HTTP client and caching policy your deployment already uses.

**Outbound** (`vaid_entra.exchange`): wraps
`vaid_jwt_bridge.exchange.exchange()` - the full VAID chain verify
(signature, attenuation, revocation, trust-domain binding) runs there,
unmodified - and, only on a full pass, POSTs the bridge's own short-lived
JWT to Entra's token endpoint as a `client_assertion`, under the standard
OAuth2 client-credentials flow (Workload Identity Federation). Returns the
resulting **Entra access token**, not the bridge's own JWT.

**This yields an application-context token, never a user-context token.**
WIF's client-credentials exchange authenticates the app (the App
Registration), not any specific Entra user. A target that needs a token
asserting a specific human's Entra identity needs a materially different,
harder flow (on-behalf-of, vouched for by Entra itself) - out of scope here.

**The one-time Entra-side setup is not this package's job.** Before any
outbound exchange can succeed, an Entra tenant admin must create an App
Registration and add a federated identity credential naming this
deployment's `issuer` URL (the bridge's own `https://` issuer) and the
`subject` to check the bridge JWT's `sub` against. This is an IAM-shaped
action in an Entra tenant that no package should do unprompted.

## Live proof against a real Entra tenant

`entra-proof/` (not shipped in the wheel) mirrors
`vaid-spiffe/spire-proof/`: it proves both doors against a real Entra
tenant instead of the throwaway RSA "tenant" `vaid_entra.conformance`
generates. The inbound leg runs today from a free throwaway tenant - see
`entra-proof/SETUP.md`. The outbound leg's harness is fully built but needs
a publicly reachable `vaid_jwt_bridge` deployment to run against - see
`entra-proof/README.md` "What outbound needs".

## Not yet built

- Multi-tenant (`common`/`organizations`) issuer validation.
- User-context (on-behalf-of) outbound tokens.

## Conformance

```
pip install vaid-entra
python -m vaid_entra.conformance     # or: vaid-entra-conformance
```

Generates a throwaway in-process RSA "Entra tenant" and ID tokens - no live
Entra tenant, no network - and proves both doors run end to end and fail
closed.
