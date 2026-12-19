"""Bind-by-reference Entra mint: compose the Entra OIDC door with the
unmodified vaid_mint BYO-key root mint.

The VAID that comes out of :class:`EntraMint` operates under its own Ed25519
key (the normal vaid_mint BYO-key path, unchanged) - it is NOT signed with
anything Entra issued. The Entra identity is bound *by reference*: the ID
token is verified, and the resulting tenant/object-id pair is recorded as
metadata alongside the signed VAID - not inside it. See the README "Scope"
section for exactly what that does and does not give a verifier, and
``docs/SPEC-GAP.md`` for why (same decision vaid-spiffe made, for the same
reason - a Kore.ai/Entra buyer wants a portable, open-standard VAID, not a
substrate-locked one; see DESIGN-s1026.md S1a).

**Why there is no separate "possession" module here, unlike vaid-spiffe.**
SPIFFE needs a second proof because the SVID's own certificate is not,
itself, proof the *caller* holds its private key (a chain of bytes can be
replayed by an observer who never held the key) - vaid_spiffe.possession
closes that gap with a challenge signed by the SVID's key. An Entra ID
token has no equivalent gap to close: Entra already proved the token was
issued to a specific client via a flow Entra itself controlled, and the
*caller* still has to independently prove it holds the VAID's own Ed25519
operating key to mint anything at all - which is exactly
``vaid_mint.mint.MintService.mint_root``'s existing BYO-key
proof-of-possession (``MintPop``), required unconditionally for any BYO-key
root mint, Entra-bound or not. Verifying an Entra identity and proving
possession of the operating key are two independent checks that were
already both present; this module adds the first one and reuses the second
one unmodified, rather than inventing a parallel proof vaid_mint's own PoP
already is.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from vaid_mint import MintPop, MintService, VaidSeed
from vaid_mint.audit import AuditSink
from vaid_mint.error import IdentityError

from vaid_entra.entra_token import VerifiedEntraIdentity, verify_entra_token

__all__ = ["EntraPresentation", "EntraMintResult", "EntraMint"]


@dataclass(frozen=True)
class EntraPresentation:
    """What the holder presents at mint: the Entra-issued ID token, plus the
    JWKS/issuer/audience/tenant configuration this deployment checks it
    against."""

    #: The compact-serialized Entra ID token (JWS) the caller already holds,
    #: from whatever Entra flow its app uses - out of this module's scope.
    id_token: str
    #: The Entra tenant's JWKS, fetched out of band by the caller (see
    #: vaid_entra.entra_token's module docstring for why this module makes
    #: no HTTP call of its own).
    jwks: dict
    #: The single issuer this deployment trusts for this mint -
    #: ``https://login.microsoftonline.com/{tenant-id}/v2.0``.
    expected_issuer: str
    #: This deployment's configured client/application ID (or App ID URI).
    expected_audience: str
    #: The Entra tenant ID this deployment binds mints to.
    expected_tenant_id: str


@dataclass(frozen=True)
class EntraMintResult:
    """What :meth:`EntraMint.mint_root_with_entra_token` returns: the signed
    VAID, plus the Entra identity it was bound to by reference. The caller
    gets both from one place rather than having to separately recover the
    binding from the audit log."""

    #: The newly-minted, signed VAID document (unmodified vaid_mint shape -
    #: carries no Entra-specific field).
    vaid: dict
    #: The Entra tenant ID this VAID was bound to.
    entra_tenant_id: str
    #: The Entra object ID (subject) this VAID was bound to.
    entra_oid: str
    #: The Entra application ID of the client the token was issued to, if
    #: the token carried one.
    entra_appid: str | None


class EntraMint:
    """Mints a VAID over a verified Entra OIDC ID token, bound by reference.

    Wraps a :class:`~vaid_mint.mint.MintService` (unmodified) and an
    :class:`~vaid_mint.audit.AuditSink` - the same sink the ``MintService``
    itself was constructed with, so a mint that binds an Entra identity
    produces one audit trail, not two disconnected ones.
    """

    def __init__(self, mint: MintService, audit: AuditSink) -> None:
        self._mint = mint
        self._audit = audit

    def mint_root_with_entra_token(
        self,
        seed: VaidSeed,
        presentation: EntraPresentation,
        pop: MintPop,
        *,
        time: datetime | None = None,
    ) -> EntraMintResult:
        """Mint a root VAID bound to a verified Entra OIDC ID token.

        Fail-closed order:

        1. The ID token verifies against ``presentation.jwks`` - signature,
           issuer, audience, expiry, and the expected tenant
           (:func:`vaid_entra.entra_token.verify_entra_token`).
        2. ``seed.public_key_der`` (the VAID operating key) is present - this
           entry point is always BYO-key; there is no generate-and-discard
           Entra mint, because an operator holding neither the Entra token's
           issuing flow nor the operating key would be minting on someone
           else's behalf.
        3. The unmodified ``vaid_mint`` BYO-key PoP and root-mint path runs -
           :meth:`~vaid_mint.mint.MintService.mint_root` - exactly as it
           would for a BYO-key mint with no Entra involvement at all. This
           PoP is the proof the caller holds the operating key (see module
           docstring for why no second possession proof is needed here).
        4. A second audit event records the Entra binding, through the same
           sink the mint itself audits through.

        Every step before (3) fails closed: a bad/expired/wrong-audience/
        wrong-tenant Entra token never reaches the mint, so no PoP nonce is
        consumed and no VAID is issued for a presenter who has not proven
        the token is valid.
        """
        verified: VerifiedEntraIdentity = verify_entra_token(
            presentation.id_token,
            jwks=presentation.jwks,
            expected_issuer=presentation.expected_issuer,
            expected_audience=presentation.expected_audience,
            expected_tenant_id=presentation.expected_tenant_id,
            time=time,
        )

        if seed.public_key_der is None:
            raise IdentityError(
                "mint_root_with_entra_token: a BYO Ed25519 operating "
                "public_key_der is required - the Entra identity is bound "
                "by reference; the VAID operates under its own Ed25519 key, "
                "never anything Entra issued"
            )

        vaid = self._mint.mint_root(seed, pop)

        self._audit.record(
            "vaid_minted_with_external_identity",
            {
                "vaid_id": vaid["vaid_id"],
                "entra_tenant_id": verified.tenant_id,
                "entra_oid": verified.oid,
                "entra_appid": verified.appid,
                "binding": "by_reference",
            },
        )

        return EntraMintResult(
            vaid=vaid,
            entra_tenant_id=verified.tenant_id,
            entra_oid=verified.oid,
            entra_appid=verified.appid,
        )
