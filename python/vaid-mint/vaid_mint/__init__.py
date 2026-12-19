"""vaid-mint — the open, self-hostable reference mint for the VAID standard (Python).

The Python mirror of the Rust ``vaid-mint`` crate: mint a root VAID
(:meth:`~vaid_mint.mint.MintService.mint_root`) and mint attenuated child VAIDs
(:meth:`~vaid_mint.mint.MintService.mint_child`), where a child's authority is
always a subset of its parent's (``child ⊆ parent``).

**``mint_root`` returns the document; ``mint_child`` does not.**
:meth:`~vaid_mint.mint.MintService.mint_child` returns a
:class:`~vaid_mint.mint_types.MintChildResponse` whose ``.vaid`` holds the
document — a child's expiry can be clamped to its parent's at issuance (ADR-0007),
and that clamp is surfaced on the response rather than hidden inside a document
field that on its own looks like an ordinary expiry. The asymmetry with
``mint_root`` is deliberate; see :meth:`~vaid_mint.mint.MintService.mint_child`'s
own docstring before writing ``vaid = mint.mint_child(...)`` by symmetry.

This is the open engine of a HashiCorp-Vault-style split; the managed authority
(KMS-backed keys, the *durable, hash-chained* audit-of-record, and *durable*
revocation) is the closed
product and is deliberately NOT here. Revocation has a pluggable seam here — three-state
and lineage-aware as of 0.2.0 (:class:`~vaid_mint.revocation.RevocationCheck`,
injected together with its lineage half via
:meth:`~vaid_mint.issuer.ReferenceIssuer.with_revocation_backend`), specified in
``docs/spec/revocation.md`` R.4 and failing closed when status is unavailable.
VAID expiry (TTL) is hard-enforced at verification. What stays commercial is
durable, restart-surviving
revocation itself. Proof-of-possession reuses the ``vaid-pop`` primitive verbatim. Byte-identity of the signed VAID document with the Rust mint is locked
by the vendored cross-language vector ``vaid_mint/vectors/mint_v1.json``.

Per Decision B this is self-consistent WITHIN this repo (Rust == Python), NOT
byte-conformant against the managed authority's VAID format.

**Since 0.9.0 a bare issuer's revocation store is ABSENT, not vouching.** It has
nothing to vouch for, so it reports ``UNAVAILABLE`` and
:meth:`~vaid_mint.issuer.ReferenceIssuer.verify_vaid` fails closed on documents
this issuer has just minted. That is the point: a revocation answer you could not
obtain must not read as *nothing is revoked* (R.4.5). The example below therefore
asks for the pre-0.9.0 fail-OPEN posture BY NAME, with
:meth:`~vaid_mint.issuer.ReferenceIssuer.assuming_nothing_revoked` — correct for a
local example, and wrong for anything that must survive a restart, which wants
:meth:`~vaid_mint.issuer.ReferenceIssuer.with_revocation_backend` and two durable
halves instead.

The block below is executed by ``tests/test_docstring_examples.py``, which parses
it out of this docstring and runs it. It cannot go stale without that test going
red.

**Since 0.10.0 each ``scope_boundary`` entry is a typed object**, built with
:func:`~vaid_mint.document.prefix_entry` (ADR-0009). The pre-0.10.0 spelling
``scope_boundary=["data.acme"]`` is worth naming because of HOW it fails: Python
has no string-to-entry coercion (Rust's ``From<&str> for ScopeBoundaryEntry``
has no Python equivalent), so the bare list is accepted by ``mint_root`` and by
:meth:`~vaid_mint.issuer.ReferenceIssuer.verify_vaid`, which both work on the
in-memory document, and is then refused by
:func:`~vaid_mint.verify.parse_vaid_document` the moment the credential is read
back off the wire. It produces a ``sig_version`` 4 document that no verifier can
parse, with nothing failing at the point the mistake is made.

Usage::

    from vaid_mint import ReferenceIssuer, InMemoryAudit, MintService, VaidSeed
    from vaid_mint import InsecurePermitAll, prefix_entry

    issuer = ReferenceIssuer.ephemeral(24, "vaid.example").assuming_nothing_revoked()
    # `MintService` defaults `mint_root` to deny-by-default (`DenyAll`).
    # `InsecurePermitAll` is asked for BY NAME here — fine for a quickstart with
    # no real caller/operator authority to check, never for production. A
    # production deployment supplies a real `AuthorizationGate` instead.
    mint = MintService(issuer, InMemoryAudit(), authz=InsecurePermitAll())
    vaid = mint.mint_root(VaidSeed(agent_class="orchestrator", version="1.0.0",
                                   tenant_id="acme",
                                   scope_boundary=[prefix_entry("data.acme")],
                                   capability_set=["read"]))
    assert issuer.verify_vaid(vaid)
"""

from vaid_mint.audit import AuditEntry, AuditSink, InMemoryAudit, NoopAudit
from vaid_mint.attestation import (
    ATTESTATION_VERSION,
    AttestationBundle,
    build_unsigned_attestation,
    canonical_attestation_signing_bytes,
    verify_attestation_authenticity,
)
from vaid_mint.chain import (
    ChainVerification,
    KernelKeyMap,
    KernelKeyResolver,
    PresentedBundle,
    SingleKernelKey,
    verify_chain,
    verify_chain_at,
    verify_chain_with,
)
from vaid_mint.authz import AuthorizationGate, DenyAll, InsecurePermitAll
from vaid_mint.document import (
    VAID_SIG_VERSION_V4,
    RECOGNISED_SCOPE_KINDS,
    SCOPE_KIND_PREFIX,
    boundary_is_evaluable,
    entry_claimed_resource,
    entry_is_evaluable,
    is_well_formed_scope_boundary,
    is_well_formed_scope_entry,
    prefix_entry,
    build_unsigned_vaid_document,
    canonical_vaid_signing_bytes,
    compute_lineage_hash,
    has_capability,
    is_expired,
    has_conforming_timestamps,
    is_in_scope,
    require_vaid_shape,
)
from vaid_mint.error import (
    AuditError,
    CallerMismatchError,
    ConfigError,
    IdentityError,
    MalformedDocumentError,
    MintError,
    UnauthorizedError,
)
from vaid_mint.issuer import DEFAULT_VAID_TTL_HOURS, ReferenceIssuer
from vaid_mint.mint import (
    DEFAULT_MAX_DELEGATION_DEPTH,
    MINT_POP_FRESHNESS_SECS,
    MintService,
    caps_attenuate,
    scope_attenuates,
    scope_attenuates_within,
    scope_attenuation_reason,
    AttenuationReason,
    tenant_attenuates,
    validate_max_delegation_depth,
)
from vaid_mint.mint_types import (
    MintChildResponse,
    MintPop,
    VaidSeed,
    build_mint_pop_payload,
)
from vaid_mint.verify import (
    parse_vaid_document,
    verify_lineage_hash,
    verify_vaid_authenticity,
    verify_vaid_authenticity_graded,
    verify_vaid_standing,
    verify_vaid_standing_bound,
    verify_vaid_standing_bound_from_json,
    verify_vaid_standing_from_json,
    ExpectedCaller,
    VaidVerdict,
)
from vaid_mint.revocation import (
    InMemoryLineageStore,
    InMemoryRevocationList,
    LineageResolver,
    LineageStore,
    ParentResolution,
    RevocationBackend,
    RevocationCheck,
    RevocationStatus,
    assemble_lineage,
)

__all__ = [
    "ReferenceIssuer",
    "MintService",
    "VaidSeed",
    "MintPop",
    "MintChildResponse",
    "build_mint_pop_payload",
    "canonical_vaid_signing_bytes",
    "compute_lineage_hash",
    "build_unsigned_vaid_document",
    "is_in_scope",
    "is_expired",
    "has_conforming_timestamps",
    "has_capability",
    "scope_attenuates",
    "scope_attenuates_within",
    "scope_attenuation_reason",
    "AttenuationReason",
    "caps_attenuate",
    "tenant_attenuates",
    "VAID_SIG_VERSION_V4",
    "RECOGNISED_SCOPE_KINDS",
    "SCOPE_KIND_PREFIX",
    "boundary_is_evaluable",
    "entry_claimed_resource",
    "entry_is_evaluable",
    "is_well_formed_scope_boundary",
    "is_well_formed_scope_entry",
    "prefix_entry",
    "MINT_POP_FRESHNESS_SECS",
    "DEFAULT_VAID_TTL_HOURS",
    "RevocationCheck",
    "RevocationStatus",
    "InMemoryLineageStore",
    "InMemoryRevocationList",
    "LineageResolver",
    "LineageStore",
    "RevocationBackend",
    "ParentResolution",
    "assemble_lineage",
    "verify_vaid_authenticity",
    "verify_lineage_hash",
    "VaidVerdict",
    "verify_vaid_authenticity_graded",
    "verify_vaid_standing",
    "verify_vaid_standing_from_json",
    "verify_vaid_standing_bound",
    "verify_vaid_standing_bound_from_json",
    "ExpectedCaller",
    "parse_vaid_document",
    "verify_chain",
    "ChainVerification",
    "PresentedBundle",
    "verify_chain_with",
    "verify_chain_at",
    "KernelKeyResolver",
    "SingleKernelKey",
    "KernelKeyMap",
    "AttestationBundle",
    "ATTESTATION_VERSION",
    "build_unsigned_attestation",
    "canonical_attestation_signing_bytes",
    "verify_attestation_authenticity",
    "AuditSink",
    "AuditEntry",
    "InMemoryAudit",
    "NoopAudit",
    "AuthorizationGate",
    "InsecurePermitAll",
    "DenyAll",
    "MintError",
    "UnauthorizedError",
    "IdentityError",
    "AuditError",
    "ConfigError",
    "MalformedDocumentError",
    "CallerMismatchError",
    "require_vaid_shape",
    "DEFAULT_MAX_DELEGATION_DEPTH",
    "validate_max_delegation_depth",
]

__version__ = "0.12.0"
