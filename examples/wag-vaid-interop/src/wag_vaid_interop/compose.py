"""Unit 3: compose a WAG-authenticated workload identity with a VAID
delegation chain.

Shape of the worked example
----------------------------
- **Agent A** is the delegator. Its VAID is a *root*, minted over a verified
  SPIFFE SVID through the existing, unmodified :mod:`vaid_spiffe` path
  (``SpiffeMint.mint_root_with_svid`` — see ``python/vaid-spiffe`` in this
  repo). The SVID itself comes from :mod:`wag_vaid_interop.devpki`, a local/dev stand-in
  for SPIRE (see that module's docstring for exactly what is stubbed).
- **Agent B** is the actor. It authenticates separately as a workload to a
  :class:`~wag_vaid_interop.wag.WorkloadIdentityProvider` and obtains a WAG
  assertion (Unit 2). That assertion is verified by the relying party's own
  AS-side check (:func:`wag_vaid_interop.wag.verify_wag`), recovering B's
  ``(iss, sub)`` identity.
- B's VAID is a **child of A's**, minted through the UNMODIFIED
  ``vaid_mint.mint_child`` attenuation path with a ``scope_boundary`` the
  caller must choose strictly narrower than A's (``mint_child`` raises
  ``UnauthorizedError`` otherwise — this harness does not re-implement that
  check, it only supplies a seed and lets the existing gate enforce it).

Carrying the WAG identity as an ``act`` claim
----------------------------------------------
RFC 8693 token exchange carries the original/delegating identity in an
``act`` (actor) claim. VAID's signed document has no field for one, and
widening its wire format would touch ``vaid_mint`` core, which this example
deliberately does not edit. So the ``act`` claim is carried **by reference**, the same pattern
:class:`vaid_spiffe.mint.SpiffeMint` already uses for the SPIFFE identity it
binds to a root VAID: not inside the signed bytes, but in the audit trail and
in the structured result handed back to the caller
(:class:`DelegationResult`). A relying party that wants the WAG identity
bound *inside* the signed document would need a VAID scope-boundary kind or
document field for it — a protocol change, not something this example can
retrofit from outside ``vaid_mint``.
"""

from __future__ import annotations

from dataclasses import dataclass

from vaid_mint import MintPop, MintService, ReferenceIssuer, VaidSeed
from vaid_mint.audit import AuditSink
from vaid_mint.mint_types import MintChildResponse
from vaid_spiffe import SpiffeMint, SpiffeMintResult, SvidPresentation
from vaid_spiffe.possession import SvidPossession

from wag_vaid_interop.wag import AgentRecord


@dataclass(frozen=True)
class ActClaim:
    """RFC 8693 ``act`` claim shape, populated from a verified WAG
    :class:`~wag_vaid_interop.wag.AgentRecord`: ``{"act": {"sub": ..., "iss": ...}}``.
    Nested ``act.act`` (a chain of actors) is RFC 8693's own mechanism for
    more than one hop; this harness only has one WAG-authenticated actor, so
    it is not exercised here."""

    sub: str
    iss: str

    def as_claim(self) -> dict:
        return {"act": {"sub": self.sub, "iss": self.iss}}


@dataclass(frozen=True)
class DelegationResult:
    """Everything a relying party needs to see who authorised B and that B's
    authority is no wider than A's."""

    #: Agent A's root VAID (the delegator's authority).
    root_vaid: dict
    #: The SPIFFE identity A's root was bound to, by reference (Unit 3 §1).
    root_spiffe_id: str
    #: Agent B's child VAID (the narrower, delegated authority it actually acts under).
    child_vaid: dict
    #: Whether the child's expiry was clamped to the parent's (ADR-0007).
    child_expiry_bounded_by_parent: bool
    #: B's verified WAG identity.
    actor: AgentRecord
    #: The RFC 8693 act claim binding B's WAG identity to this delegation, by reference.
    act_claim: ActClaim


def mint_delegator_root(
    mint: MintService,
    audit: AuditSink,
    *,
    trust_bundle_der: list[bytes],
    trust_domain: str,
    seed: VaidSeed,
    svid_leaf_der: bytes,
    svid_possession: SvidPossession,
    pop: MintPop,
) -> SpiffeMintResult:
    """Mint Agent A's root VAID over its verified SPIFFE SVID. Thin wrapper
    naming the step for the demo script; does no work :class:`SpiffeMint`
    does not already do."""
    spiffe_mint = SpiffeMint(
        mint, audit, trust_bundle=trust_bundle_der, expected_trust_domain=trust_domain
    )
    presentation = SvidPresentation(leaf=svid_leaf_der, intermediates=[], possession=svid_possession)
    return spiffe_mint.mint_root_with_svid(seed, presentation, pop)


def delegate_to_wag_actor(
    mint: MintService,
    audit: AuditSink,
    *,
    root: dict,
    root_spiffe_id: str,
    actor: AgentRecord,
    child_seed: VaidSeed,
    child_pop: MintPop,
) -> DelegationResult:
    """Mint B's child VAID, narrower than A's root, and bind it by reference
    to B's verified WAG identity via an RFC 8693 ``act`` claim.

    Raises whatever ``mint_child`` itself raises
    (``vaid_mint.error.UnauthorizedError``) if ``child_seed`` is not strictly
    narrower than ``root`` — this function adds no attenuation check of its
    own; the existing mint is the single source of truth for that property.
    """
    response: MintChildResponse = mint.mint_child(child_seed, root, child_pop)
    act = ActClaim(sub=actor.sub, iss=actor.iss)

    audit.record(
        "vaid_child_bound_to_wag_actor",
        {
            "root_vaid_id": root["vaid_id"],
            "child_vaid_id": response.vaid["vaid_id"],
            "act": act.as_claim()["act"],
            "binding": "by_reference",
        },
    )

    return DelegationResult(
        root_vaid=root,
        root_spiffe_id=root_spiffe_id,
        child_vaid=response.vaid,
        child_expiry_bounded_by_parent=response.expiry_bounded_by_parent,
        actor=actor,
        act_claim=act,
    )
