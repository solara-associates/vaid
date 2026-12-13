"""vaid-entra — Microsoft Entra ID adapter for the VAID standard.

Two independent directions, mirroring ``vaid-spiffe`` (inbound) and
``vaid-jwt-bridge`` (outbound) - see DESIGN-s1026.md for the full design
this package implements:

- **Inbound** (:mod:`vaid_entra.mint`): mint a root VAID over a verified
  Entra OIDC ID token, bound by reference (not inside the signed document -
  see ``docs/SPEC-GAP.md``).
- **Outbound** (:mod:`vaid_entra.exchange`): exchange a verified VAID chain
  for a genuine Entra access token, via Workload Identity Federation (WIF).
  Yields an application-context token, never a user-context one.

Usage (inbound)::

    from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
    from vaid_entra import EntraMint, EntraPresentation

    audit = InMemoryAudit()
    issuer = ReferenceIssuer.ephemeral(24, "vaid.example").assuming_nothing_revoked()
    mint = EntraMint(MintService(issuer, audit), audit)

    result = mint.mint_root_with_entra_token(
        VaidSeed(
            agent_class="orchestrator", version="1.0.0", tenant_id="acme",
            scope_boundary=[prefix_entry("data.acme")], capability_set=["read"],
            public_key_der=operating_public_key_der,
        ),
        EntraPresentation(
            id_token=entra_id_token, jwks=entra_jwks,
            expected_issuer="https://login.microsoftonline.com/<tenant-id>/v2.0",
            expected_audience="<app-client-id>", expected_tenant_id="<tenant-id>",
        ),
        pop,
    )

Usage (outbound)::

    from vaid_jwt_bridge import ExchangeRequest
    from vaid_entra import exchange_for_entra

    result = exchange_for_entra(
        ExchangeRequest(leaf=leaf_vaid, chain=(), audience="<app-client-id>"),
        keys=trusted_keys, revocation=revocation,
        bridge_issuer="https://bridge.example.com", bridge_signer=signer,
        entra_tenant_id="<tenant-id>", entra_client_id="<app-client-id>",
        scope="api://target-app/.default",
    )
"""

from vaid_entra.entra_token import VerifiedEntraIdentity, verify_entra_token
from vaid_entra.exchange import (
    CLIENT_ASSERTION_TYPE_JWT_BEARER,
    GRANT_TYPE_CLIENT_CREDENTIALS,
    TokenEndpointClient,
    UrllibTokenEndpointClient,
    WifError,
    WifIssued,
    exchange_for_entra,
)
from vaid_entra.mint import EntraMint, EntraMintResult, EntraPresentation

__all__ = [
    "VerifiedEntraIdentity",
    "verify_entra_token",
    "EntraMint",
    "EntraMintResult",
    "EntraPresentation",
    "exchange_for_entra",
    "WifIssued",
    "WifError",
    "TokenEndpointClient",
    "UrllibTokenEndpointClient",
    "CLIENT_ASSERTION_TYPE_JWT_BEARER",
    "GRANT_TYPE_CLIENT_CREDENTIALS",
]

__version__ = "0.1.0"
