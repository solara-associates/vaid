"""The VAID A2A extension's reference verifier.

Implements the verification order from ``docs/a2a/v1/extension.md`` §5:
signature, expiry, chain integrity, per-hop attenuation, requested-action
scope, revocation — fail closed at the first failing step, and "could not
determine" is never folded into either a pass or a specific denial.

Takes an A2A ``Message`` as a plain ``dict`` (no dependency on ``a2a-python``
or any A2A SDK, per the brief: this works against any A2A server or client
that produces message-shaped dicts) plus the trust configuration an
``AgentCard``'s extension entry would declare (§2) and a
:class:`~vaid_mint.revocation.RevocationCheck` the caller already has wired to
its own revocation store.

Every check here is delegated to the existing ``vaid_mint`` primitives — this
module extracts the VAID(s) from A2A metadata, builds the key resolver from
the trust config, and calls them in the specified order. It is not a second
implementation of signature, attenuation or revocation checking.
"""

from __future__ import annotations

import base64
import binascii
import enum
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from vaid_mint.attestation import AttestationBundle
from vaid_mint.chain import (
    ChainVerification,
    PresentedBundle,
    verify_chain_at,
)
from vaid_mint.document import boundary_is_evaluable, is_expired_at, is_in_scope
from vaid_mint.issuer_identity import kernel_key_thumbprint
from vaid_mint.revocation import RevocationCheck, RevocationStatus, assemble_lineage
from vaid_mint.verify import VaidVerdict, verify_vaid_authenticity_graded

#: This extension's permanent URI (see docs/a2a/v1/extension.md §0), decided
#: by Allan in the session 306 follow-up. Importing this constant, rather
#: than a caller hardcoding the string, is what makes a future version's URI
#: a one-file change instead of a grep-and-replace across every consumer.
EXTENSION_URI = "https://github.com/solara-associates/vaid/blob/main/docs/a2a/v1/extension.md"

#: Where the leaf VAID document lives in ``Message.metadata`` (spec §4).
METADATA_VAID_KEY = f"{EXTENSION_URI}/vaid"

#: Where the presented ancestor documents live in ``Message.metadata`` (spec §4).
METADATA_CHAIN_KEY = f"{EXTENSION_URI}/vaidChain"


class VerifyCode(enum.Enum):
    """Why :func:`verify_a2a_message` allowed or denied a request — the reason
    alongside the boolean, for the same reason
    :class:`~vaid_mint.verify.VaidVerdict` is graded rather than a bare bool:
    a caller that cannot tell "forged" from "I could not check revocation"
    cannot log, alert, or retry the two differently.

    Values are the wire strings used in ``docs/a2a/v1/vectors/*.json``'s
    ``expected_error_code`` and in this module's docstrings — not a new
    vocabulary; each name maps onto an existing ``VaidVerdict`` or
    ``ChainVerification`` member except :attr:`ALLOWED`, :attr:`NO_VAID` and
    :attr:`OUT_OF_SCOPE`, which this extension adds because they are extension
    -level concerns (metadata presence; the specific requested action) that
    ``vaid_mint`` itself has no occasion to name.
    """

    ALLOWED = "allowed"
    NO_VAID = "no_vaid"
    UNPARSEABLE = "unparseable"
    UNSUPPORTED_SIG_VERSION = "unsupported_sig_version"
    MALFORMED_TRUST_DOMAIN = "malformed_trust_domain"
    ISSUER_MISMATCH = "issuer_mismatch"
    LINEAGE_INCONSISTENT = "lineage_inconsistent"
    INAUTHENTIC = "inauthentic"
    EXPIRED = "expired"
    UNKNOWN_SCOPE_KIND = "unknown_scope_kind"
    UNVERIFIABLE = "unverifiable"
    NOT_ATTENUATED = "not_attenuated"
    CONSENT_EXPIRED = "consent_expired"
    OUT_OF_SCOPE = "out_of_scope"
    REVOKED = "revoked"
    INDETERMINATE = "indeterminate"

    @property
    def is_determined_denial(self) -> bool:
        """True for a positive refusal (forged, attenuation violated,
        revoked, ...); false for :attr:`ALLOWED`, :attr:`NO_VAID` (when
        permitted to pass through) and :attr:`INDETERMINATE` — the "could not
        tell" state is deliberately not a determined denial, mirroring
        ``VaidVerdict.INDETERMINATE``'s own docstring: both are refusals, only
        one is an accusation."""
        return self not in (VerifyCode.ALLOWED, VerifyCode.NO_VAID, VerifyCode.INDETERMINATE)


@dataclass(frozen=True)
class VerifyResult:
    """The outcome of :func:`verify_a2a_message`. ``allowed`` is the one field
    a caller in a hurry needs; ``code`` and ``reason`` are there for the
    caller that logs, alerts, or has to explain a denial to an operator."""

    allowed: bool
    code: VerifyCode
    reason: str


def _allow(code: VerifyCode, reason: str) -> VerifyResult:
    return VerifyResult(allowed=True, code=code, reason=reason)


def _deny(code: VerifyCode, reason: str) -> VerifyResult:
    return VerifyResult(allowed=False, code=code, reason=reason)


_AUTHENTICITY_VERDICT_TO_CODE: dict[VaidVerdict, VerifyCode] = {
    VaidVerdict.UNSUPPORTED_SIG_VERSION: VerifyCode.UNSUPPORTED_SIG_VERSION,
    VaidVerdict.MALFORMED_TRUST_DOMAIN: VerifyCode.MALFORMED_TRUST_DOMAIN,
    VaidVerdict.ISSUER_MISMATCH: VerifyCode.ISSUER_MISMATCH,
    VaidVerdict.LINEAGE_INCONSISTENT: VerifyCode.LINEAGE_INCONSISTENT,
    VaidVerdict.INAUTHENTIC: VerifyCode.INAUTHENTIC,
}

_CHAIN_VERDICT_TO_CODE: dict[ChainVerification, VerifyCode] = {
    ChainVerification.INAUTHENTIC: VerifyCode.INAUTHENTIC,
    ChainVerification.UNVERIFIABLE: VerifyCode.UNVERIFIABLE,
    ChainVerification.NOT_ATTENUATED: VerifyCode.NOT_ATTENUATED,
    ChainVerification.EXPIRED: VerifyCode.EXPIRED,
    ChainVerification.CONSENT_EXPIRED: VerifyCode.CONSENT_EXPIRED,
}


#: Length of a raw Ed25519 public key. ``trustedIssuers`` carries raw keys,
#: never DER or PEM (spec §2.1), so this is the only accepted length.
_ED25519_PUBLIC_KEY_BYTES = 32

#: Unpadded base64url alphabet, anchored and non-empty. ``=`` is deliberately
#: absent: spec §2.1 specifies the unpadded form, so a padded string is a
#: padding error rather than an alternative spelling.
_B64URL_UNPADDED = re.compile(r"[A-Za-z0-9_-]+")


def _strict_b64url_decode(value: str) -> bytes:
    """Decode ``value`` as **strict unpadded base64url**, raising
    :class:`ValueError` on anything that is not exactly that.

    Strict means all three of the following are errors, not inputs to be
    repaired, because each of them makes the decoded bytes something other
    than what the configuration file literally says (spec §2.1):

    - a character outside the unpadded base64url alphabet, ``=`` included,
      which :func:`base64.urlsafe_b64decode` would otherwise DISCARD, so
      ``"!!!!"`` decoded to ``b""`` and was accepted as a key;
    - a length that no base64 string can have (``len % 4 == 1``), and the
      empty string, which decoded to zero bytes;
    - a non-canonical encoding: a final character whose unused low bits are
      not zero, so two distinct strings decode to the same bytes and the
      thumbprint a reader derives by hand from the configured text need not
      be the one the loader files the key under.

    Canonicality is checked by re-encoding rather than by masking bits, so
    the assertion is the one that matters directly: this string is the one
    and only base64url spelling of these bytes.
    """
    if not _B64URL_UNPADDED.fullmatch(value):
        raise ValueError(
            "not strict unpadded base64url (allowed characters are A-Z, a-z, "
            "0-9, '-' and '_', with no '=' padding, and the value must not "
            "be empty)"
        )
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise ValueError(
            "non-canonical base64url: the trailing bits of the final "
            "character are not zero, so this is not the unique encoding of "
            "the bytes it decodes to"
        )
    return decoded


@dataclass(frozen=True)
class _TrustedIssuer:
    """One resolved ``trustedIssuers`` entry: a kernel key, filed under its
    own derived thumbprint, paired with the trust domain spec §2 declares
    that key for. ``vaid_mint.chain.KernelKeyMap`` keeps only the key bytes
    — correct for its own job, selecting a key to check a signature against
    — so this extension keeps the pairing itself, the half spec §2's
    ``trustedIssuers`` row and §5 step 1 both require ("a kernel public key
    this agent trusts for the claimed ``trust_domain``") and that
    ``vaid_mint.mint.tenant_attenuates`` documents as deliberately out of
    band for ``vaid_mint`` to enforce on its own."""

    public_key: bytes
    trust_domain: str


class _TrustedIssuerMap:
    """Resolves a kernel key by thumbprint like
    :class:`~vaid_mint.chain.KernelKeyMap` (and satisfies the same
    ``KernelKeyResolver`` protocol, so it can be passed straight to
    :func:`~vaid_mint.chain.verify_chain_at`), while also answering which
    trust domain each resolved key is bound to."""

    def __init__(self, entries: dict[str, _TrustedIssuer]) -> None:
        self._entries = entries

    def resolve_key(self, thumbprint: str) -> bytes | None:
        entry = self._entries.get(thumbprint)
        return entry.public_key if entry else None

    def trust_domain_for(self, thumbprint: str) -> str | None:
        """The trust domain this map's ``trustedIssuers`` configuration
        binds to ``thumbprint``, or ``None`` if ``thumbprint`` resolves to no
        trusted key."""
        entry = self._entries.get(thumbprint)
        return entry.trust_domain if entry else None


class TrustedIssuersConfigError(ValueError):
    """``trust_config.trustedIssuers`` itself is malformed in a way spec §2
    forbids outright, rather than in a way that merely resolves to no
    trusted key. Raised by :func:`_build_key_resolver`, never swallowed:
    an operator who misconfigures this list needs to find out at startup,
    not have it silently narrowed to "the entries we could make sense of"."""


def _build_key_resolver(trust_config: dict) -> _TrustedIssuerMap:
    """Build a :class:`_TrustedIssuerMap` from an ``AgentCard`` extension
    entry's ``params`` shape — ``{"trustedIssuers": [{"trustDomain": ...,
    "kernelPublicKey": "<base64url>"}]}`` (spec §2.1).

    Every key is filed under the thumbprint it itself derives to, never from
    a caller-supplied thumbprint, since a thumbprint alone is not key
    material (spec §2's ``trustedIssuers`` row).

    Every shape below is a configuration error, raised rather than skipped
    or narrowed to a best-guess reading (:class:`TrustedIssuersConfigError`,
    spec §2.1):

    - An entry that is not an object, or has no parseable
      ``kernelPublicKey``: missing entirely (``{}``), present but not a
      string, or a string that is not **strict unpadded base64url decoding
      to exactly 32 bytes** (the raw Ed25519 public key length). Strict
      rules out a character outside the unpadded base64url alphabet,
      ``=`` padding, and a non-canonical final character, each of which a
      non-strict decoder would accept or quietly repair into bytes the
      configuration never named. There is no reading of such an entry that
      resolves to key material the loader could actually trust.
    - An entry with a parseable ``kernelPublicKey`` but no ``trustDomain``:
      a key with no domain it is trusted for binds to nothing, so accepting
      it silently would make every document's claimed ``trust_domain``
      effectively unchecked for that key.
    - The same kernel public key listed more than once: whichever domain a
      lookup happens to land on last at build time would otherwise decide,
      silently, which domain that key is actually trusted for.
    """
    issuers = trust_config.get("trustedIssuers") or []
    entries: dict[str, _TrustedIssuer] = {}
    domains_by_thumbprint: dict[str, list[str]] = {}
    for entry in issuers:
        if not isinstance(entry, dict):
            raise TrustedIssuersConfigError(
                f"trust_config.trustedIssuers entry {entry!r} is not an "
                "object, every entry must be {'trustDomain': ..., "
                "'kernelPublicKey': ...} (spec §2.1)"
            )
        raw = entry.get("kernelPublicKey")
        if not isinstance(raw, str):
            raise TrustedIssuersConfigError(
                f"trust_config.trustedIssuers entry {entry!r} has no "
                "parseable kernelPublicKey, every entry must name the raw "
                "kernel public key it trusts (spec §2.1)"
            )
        try:
            key_bytes = _strict_b64url_decode(raw)
        except (binascii.Error, ValueError) as exc:
            raise TrustedIssuersConfigError(
                f"trust_config.trustedIssuers entry for kernelPublicKey "
                f"{raw!r} could not be decoded as strict unpadded base64url: "
                f"{exc} (spec §2.1)"
            ) from exc
        if len(key_bytes) != _ED25519_PUBLIC_KEY_BYTES:
            raise TrustedIssuersConfigError(
                f"trust_config.trustedIssuers entry for kernelPublicKey "
                f"{raw!r} decodes to {len(key_bytes)} bytes, a raw Ed25519 "
                f"public key is exactly {_ED25519_PUBLIC_KEY_BYTES} bytes "
                f"(spec §2.1)"
            )
        domain = entry.get("trustDomain")
        if not isinstance(domain, str):
            raise TrustedIssuersConfigError(
                f"trust_config.trustedIssuers entry for kernel public key "
                f"{raw!r} has no trustDomain, every entry must name the "
                "domain its key is trusted for (spec §2.1)"
            )
        thumbprint = kernel_key_thumbprint(key_bytes)
        domains_by_thumbprint.setdefault(thumbprint, []).append(domain)
        entries[thumbprint] = _TrustedIssuer(public_key=key_bytes, trust_domain=domain)

    for thumbprint, domains in domains_by_thumbprint.items():
        if len(domains) > 1:
            raise TrustedIssuersConfigError(
                f"trust_config.trustedIssuers lists kernel key thumbprint "
                f"{thumbprint!r} more than once, for domains {domains!r}, "
                "a key must be trusted for exactly one trust_domain, never "
                "whichever domain the last entry happened to list (spec §2.1)"
            )
    return _TrustedIssuerMap(entries)


def verify_a2a_message(
    message: dict,
    *,
    trust_config: dict,
    revocation: RevocationCheck,
    requested_action: str | None,
    now: datetime | None = None,
    require_vaid: bool = False,
) -> VerifyResult:
    """Verify the VAID(s) carried on an A2A ``Message`` under this extension.

    :param message: the A2A ``Message`` as a plain dict. Only ``message["metadata"]``
        is read.
    :param trust_config: this extension's ``AgentCard`` ``params`` — at minimum
        ``{"trustedIssuers": [...]}`` as built by :func:`_build_key_resolver`.
    :param revocation: the caller's revocation seam, consulted over the full
        assembled lineage (spec §5 step 6). Never resolved or looked up by this
        function — the caller owns that, exactly as ``vaid_mint`` requires.
    :param requested_action: the resource/action the message is asking this
        agent to perform, checked against the leaf's own ``scope_boundary``
        (spec §5 step 5, ``vaid_mint.document.is_in_scope``). Required, with
        no default, so that skipping this check is always a decision a
        caller makes by name — passing ``None`` explicitly — never something
        that happens because a caller forgot the argument. Pass ``None``
        only when the caller enforces this check elsewhere, or when this
        call is checking standing rather than a specific action.
    :param now: the verification instant. Defaults to the system clock;
        pass an explicit value for a reproducible verdict (replaying a vector,
        a historical decision) rather than asserting against whenever this
        happened to run — the same rule :func:`~vaid_mint.chain.verify_chain_at`
        states for itself.
    :param require_vaid: mirrors the extension's own ``params.requireVaid``
        (spec §2). If ``True``, a message with no VAID under
        :data:`METADATA_VAID_KEY` is denied (:attr:`VerifyCode.NO_VAID`) rather
        than passed through.

    Returns a :class:`VerifyResult`. Never raises for a malformed or absent
    VAID — that is :attr:`VerifyCode.NO_VAID` or :attr:`VerifyCode.UNPARSEABLE`,
    a result, not an exception, mirroring
    :func:`~vaid_mint.verify.verify_vaid_standing_from_json`'s own refusal-not-
    raise convention.
    """
    now = now or datetime.now(timezone.utc)

    # Built first, before any metadata-shaped early return below, so a
    # malformed trust_config (spec §2: duplicate key across trust domains,
    # or an entry missing trustDomain) always raises
    # TrustedIssuersConfigError, independent of whether this particular
    # message happens to carry a VAID at all. A config mistake is a defect
    # in the caller's configuration, not a property of any one request.
    keys = _build_key_resolver(trust_config)

    metadata = message.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    leaf = metadata.get(METADATA_VAID_KEY)
    chain_raw = metadata.get(METADATA_CHAIN_KEY)

    if leaf is None:
        # A /vaidChain carrying anything other than "absent" or an empty list
        # names ancestors of a leaf that was never presented -- a defect in
        # the SHAPE of the input, not a property any one ancestor carries on
        # its own (spec §4). This is checked, and refused as malformed,
        # before requireVaid is consulted: a malformed message is not "no
        # VAID", it is bad input, and NO_VAID's pass-through/denial is
        # reserved for a hop that genuinely carries none. An absent
        # /vaidChain key and a present, empty one are deliberately NOT
        # distinguished from each other here: both assert zero ancestors,
        # which is consistent with there being no leaf either, so there is
        # nothing for either shape to be inconsistent with.
        if chain_raw is not None and chain_raw != []:
            return _deny(
                VerifyCode.UNPARSEABLE,
                f"metadata[{METADATA_CHAIN_KEY!r}] is present and non-empty, but "
                f"metadata[{METADATA_VAID_KEY!r}] (the leaf) is absent",
            )
        if require_vaid:
            return _deny(
                VerifyCode.NO_VAID,
                f"no VAID present under metadata key {METADATA_VAID_KEY!r}, and "
                "requireVaid is set",
            )
        # The extension degrades to absent, never to a weaker check (spec §2,
        # requireVaid row): a hop carrying no VAID is simply outside this
        # extension's concern when requireVaid is false.
        return _allow(
            VerifyCode.NO_VAID,
            "no VAID present under the extension's metadata key; requireVaid "
            "is not set, so this extension makes no claim about this message",
        )
    if not isinstance(leaf, dict):
        return _deny(
            VerifyCode.UNPARSEABLE,
            f"metadata[{METADATA_VAID_KEY!r}] is present but is not a VAID "
            "document object",
        )

    if chain_raw is None:
        chain_raw = []
    if not isinstance(chain_raw, list) or not all(isinstance(d, dict) for d in chain_raw):
        return _deny(
            VerifyCode.UNPARSEABLE,
            f"metadata[{METADATA_CHAIN_KEY!r}] is present but is not a list of "
            "VAID document objects",
        )

    # ── Step 1: signature / authenticity of the LEAF, including the LEAF's
    # own trust-domain binding ──
    #
    # The binding check (spec §2's trustedIssuers row pairs a trust domain
    # with a key; §5 step 1 requires "a kernel public key this agent trusts
    # for the claimed trust_domain") runs first, ahead of the signature
    # check, so an unrecognised issuer or a misbound domain (ISSUER_MISMATCH)
    # is distinguishable from a recognised, correctly-bound issuer whose
    # signature does not verify (INAUTHENTIC) — chain.py's own key-resolution
    # closure collapses both into INAUTHENTIC, which is correct for a chain
    # hop but loses a distinction §5's audit-trail note asks the extension to
    # keep for the leaf.
    #
    # Deliberately scoped to the LEAF alone: this check must run, and fail
    # on the leaf's own defects, before anything about the presented chain
    # is examined. A misbound ancestor is a step 3 concern (below); folding
    # it in here would make the leaf's own INAUTHENTIC/ISSUER_MISMATCH
    # outcome depend on what else happens to be present in /vaidChain, which
    # is the exact nondeterminism this ordering exists to remove (spec §5,
    # "the order is load-bearing").
    thumbprint = leaf.get("kernel_key_thumbprint")
    key = keys.resolve_key(thumbprint) if isinstance(thumbprint, str) else None
    if key is None:
        return _deny(
            VerifyCode.ISSUER_MISMATCH,
            f"no trusted kernel key for thumbprint {thumbprint!r}, this issuer "
            "is not in trust_config.trustedIssuers",
        )
    bound_domain = keys.trust_domain_for(thumbprint)
    if bound_domain != leaf.get("trust_domain"):
        return _deny(
            VerifyCode.ISSUER_MISMATCH,
            f"leaf claims trust_domain {leaf.get('trust_domain')!r}, but kernel "
            f"key thumbprint {thumbprint!r} is trusted under "
            f"trust_config.trustedIssuers only for {bound_domain!r}: a key is "
            "trusted for the domain it is paired with, not for any domain a "
            "document claims",
        )
    authenticity = verify_vaid_authenticity_graded(key, leaf)
    if authenticity is not VaidVerdict.VALID:
        code = _AUTHENTICITY_VERDICT_TO_CODE.get(authenticity, VerifyCode.INAUTHENTIC)
        return _deny(code, f"leaf authenticity check failed: {authenticity.code}")

    # ── Step 2: leaf expiry / TTL ──
    #
    # verify_chain_at deliberately does NOT check the leaf's own expiry (only
    # ancestors — see chain.py's "THE LEAF IS DELIBERATELY NOT CHECKED HERE"),
    # so this extension checks it here, between authenticity and chain
    # integrity, per spec §5.
    if is_expired_at(leaf, now):
        return _deny(VerifyCode.EXPIRED, "leaf VAID has passed its own expires_at")

    # ── Step 2a: every scope_boundary entry on the LEAF is one this verifier
    # can read ──
    #
    # ADR-0009 S.10. A `scope_boundary` entry carries a `kind`, and an entry
    # whose kind this verifier does not recognise refuses the WHOLE boundary
    # and therefore the whole request. An unrecognised kind can only ever
    # NARROW what the signer granted, so treating it as absent would grant
    # authority the signer withheld.
    #
    # Placed exactly where vaid_mint.verify.verify_vaid_standing places it:
    # after authenticity, because a content-level complaint about bytes that
    # have not been authenticated is meaningless; after expiry, because expiry
    # is the cheaper and more actionable fact where both hold; before
    # revocation, because a credential that can never be used should not cost
    # a lookup. Two copies of that ordering is how the extension and the
    # library come to disagree about which denial a caller sees.
    #
    # Scoped to the LEAF alone, for the same reason step 1 is: this step MUST
    # reach its own verdict about the leaf's boundary without being pre-empted
    # by a defect discovered in a chain document under step 3. The identical
    # check over each ancestor is step 3a below, run inside the per-ancestor
    # loop so it settles only once that SAME ancestor's own authenticity has
    # settled -- never as one pass over the whole chain taken ahead of, or
    # instead of, that per-ancestor check.
    #
    # This function used to check every presented document's boundary -- leaf
    # and every /vaidChain document together -- in this one pass, before step
    # 3 had authenticated a single ancestor. That contradicted extension.md
    # §5 3a and scope.md S.10, which this repo had already documented (#177,
    # `dacf9e1`): a bad-ancestor-signature-plus-unknown-scope-kind input would
    # return `unknown_scope_kind` here instead of `inauthentic`. @aeoess's
    # #177 follow-up surfaced the gap; vector 20 is the ordering-trap case
    # that catches it, the same shape vector 18 catches for step 1 against
    # step 3.
    boundary = leaf.get("scope_boundary")
    if not isinstance(boundary, list) or not boundary_is_evaluable(boundary):
        return _deny(
            VerifyCode.UNKNOWN_SCOPE_KIND,
            f"document {leaf.get('vaid_id')!r} carries a scope_boundary entry "
            "of a kind this verifier does not recognise: refused rather than "
            "evaluated from the entries it could read, because an "
            "unrecognised kind can only narrow the authority granted",
        )

    # ── Step 3: chain integrity back to a trusted root ──
    #
    # Each presented chain document's own trust-domain binding is checked
    # first, over /vaidChain only (the leaf was already settled in step 1),
    # and only once the leaf itself has cleared steps 1-2, so a bad leaf
    # signature is always INAUTHENTIC on its own, never pre-empted by an
    # unrelated wrong-domain ancestor elsewhere in the presented chain (spec
    # §5 step 3 states this ordering explicitly).
    for doc in chain_raw:
        doc_thumbprint = doc.get("kernel_key_thumbprint")
        if not isinstance(doc_thumbprint, str):
            continue
        doc_bound_domain = keys.trust_domain_for(doc_thumbprint)
        if doc_bound_domain is not None and doc_bound_domain != doc.get("trust_domain"):
            return _deny(
                VerifyCode.ISSUER_MISMATCH,
                f"document {doc.get('vaid_id')!r} claims trust_domain "
                f"{doc.get('trust_domain')!r}, but kernel key thumbprint "
                f"{doc_thumbprint!r} is trusted under trust_config.trustedIssuers "
                f"only for {doc_bound_domain!r}: a key is trusted for the domain "
                "it is paired with, not for any domain a document claims",
            )

    bundle = PresentedBundle(chain_raw)

    # ── Step 3a: every ancestor's own scope_boundary is one this verifier can
    # read, checked per ancestor, immediately after THAT ancestor's own
    # authenticity settles ──
    #
    # "Ancestor" means a document in the leaf's assembled lineage -- reached
    # by walking signed `parent_vaid` links from the leaf -- never a document
    # merely occupying a position in `/vaidChain` (spec §4, §5 3a). A
    # presented document outside that lineage is not examined here.
    #
    # Authenticity is checked directly, per ancestor, rather than deferred to
    # verify_chain_at below: that call authenticates every presented document
    # as one batch and returns a single verdict for the whole chain, so it
    # cannot expose "this ancestor's signature failed" separately from "this
    # ancestor's scope_boundary is unreadable" for the SAME ancestor -- the
    # exact distinction vector 20's ordering trap requires. verify_chain_at
    # re-authenticates these same ancestors when it runs next; that is
    # redundant, never incorrect, since authenticity checking has no side
    # effect and the two calls always agree.
    #
    # An incomplete or cyclic presentation (assemble_lineage returns None) is
    # left entirely to verify_chain_at's own UNVERIFIABLE verdict below: 3a
    # never runs over a lineage that could not be assembled, because there is
    # no settled set of ancestors yet to run it over.
    lineage_ids = assemble_lineage(leaf, bundle)
    if lineage_ids is not None:
        for ancestor_id in lineage_ids[:-1]:  # root..parent; [-1] is the leaf itself
            ancestor = bundle.get(ancestor_id)
            if ancestor is None:
                break  # unresolved -- verify_chain_at's own walk reports UNVERIFIABLE
            ancestor_thumbprint = ancestor.get("kernel_key_thumbprint")
            ancestor_key = (
                keys.resolve_key(ancestor_thumbprint)
                if isinstance(ancestor_thumbprint, str)
                else None
            )
            if ancestor_key is None:
                # Mirrors chain.py's own authenticate() closure: an
                # unaccepted issuer is not a degraded issuer, it is somebody
                # else -- INAUTHENTIC for a chain hop, never ISSUER_MISMATCH
                # (reserved above for a bound-but-wrong-domain key).
                return _deny(
                    VerifyCode.INAUTHENTIC,
                    f"ancestor {ancestor_id!r} has no trusted kernel key for "
                    f"thumbprint {ancestor_thumbprint!r}",
                )
            authenticity = verify_vaid_authenticity_graded(ancestor_key, ancestor)
            if authenticity is not VaidVerdict.VALID:
                code = _AUTHENTICITY_VERDICT_TO_CODE.get(authenticity, VerifyCode.INAUTHENTIC)
                return _deny(
                    code,
                    f"ancestor {ancestor_id!r} authenticity check failed: "
                    f"{authenticity.code}",
                )
            ancestor_boundary = ancestor.get("scope_boundary")
            if not isinstance(ancestor_boundary, list) or not boundary_is_evaluable(
                ancestor_boundary
            ):
                return _deny(
                    VerifyCode.UNKNOWN_SCOPE_KIND,
                    f"document {ancestor_id!r} carries a scope_boundary entry "
                    "of a kind this verifier does not recognise: refused rather "
                    "than evaluated from the entries it could read, because an "
                    "unrecognised kind can only narrow the authority granted",
                )

    # ── Step 4: chain integrity proper, and per-hop attenuation (scope,
    # capabilities, tenant, expiry) ──
    chain_verdict = verify_chain_at(keys, leaf, bundle, AttestationBundle(), now)
    if chain_verdict is not ChainVerification.ATTENUATED:
        code = _CHAIN_VERDICT_TO_CODE.get(chain_verdict, VerifyCode.UNVERIFIABLE)
        return _deny(code, f"chain verification did not attenuate: {chain_verdict.value}")

    # ── Step 5: the requested action is within the LEAF's own scope ──
    #
    # Deliberately not subsumed by step 4: a well-attenuated chain says
    # nothing about whether the leaf's own scope_boundary covers the specific
    # action this message is asking to perform.
    if requested_action is not None and not is_in_scope(leaf, requested_action):
        return _deny(
            VerifyCode.OUT_OF_SCOPE,
            f"requested action {requested_action!r} is outside the leaf's "
            "scope_boundary",
        )

    # ── Step 6: revocation of every link, via the caller's RevocationCheck ──
    #
    # The verifier assembles the lineage (this module's job); the check only
    # answers about a lineage it is handed (vaid_mint.revocation's division of
    # labour) — never resolved or looked up by verify_a2a_message itself.
    lineage = assemble_lineage(leaf, bundle)
    if lineage is None:
        return _deny(
            VerifyCode.INDETERMINATE,
            "lineage could not be completely assembled from the presented "
            "chain — standing cannot be determined, fails closed",
        )
    status = revocation.check_lineage(lineage)
    if status is RevocationStatus.REVOKED:
        return _deny(VerifyCode.REVOKED, "a VAID in the lineage is revoked")
    if status is RevocationStatus.UNAVAILABLE:
        return _deny(
            VerifyCode.INDETERMINATE,
            "revocation check unavailable — fails closed, never read as "
            "not-revoked",
        )

    return _allow(
        VerifyCode.ALLOWED,
        "signature, expiry, chain integrity, attenuation, requested-action "
        "scope and revocation all checked clean",
    )
