"""Building the issued JWT's identity claims from a verified VAID chain.

Everything here operates on ``chain_docs``: the ordered list of VAID documents
produced the same way ``vaid_mint.chain.verify_chain_at`` builds it internally
— root first, leaf last — for a chain that has already verified
``ChainVerification.ATTENUATED``. Nothing in this module re-verifies anything;
it only re-describes an already-trusted chain as RFC 8693 claims.
See docs/jwt/v1/profile.md SS4-5 for the normative mapping this implements.
"""

from __future__ import annotations

import base64
import hashlib

import rfc8785


def build_sub_and_act(chain_docs: list[dict]) -> tuple[str, dict | None]:
    """RFC 8693 SS4.1 ``sub``/``act`` for a verified chain (profile SS4).

    ``chain_docs[0]`` (the root) becomes ``sub``. Every other hop becomes one
    level of ``act``, nested oldest-innermost to leaf-outermost — RFC 8693's
    rule that the *current* (most recent) actor is the outermost ``act`` and
    the *least recent* actor is the most deeply nested. Returns ``(sub, None)``
    when the chain has no hops beyond the root (no delegation occurred, so no
    ``act`` claim is emitted at all).
    """
    root = chain_docs[0]
    actors = chain_docs[1:]  # oldest (root's immediate child) first, leaf last
    if not actors:
        return root["vaid_id"], None

    node: dict = {"sub": actors[0]["vaid_id"]}
    for hop in actors[1:]:
        node = {"sub": hop["vaid_id"], "act": node}
    return root["vaid_id"], node


def chain_sha256(chain_docs: list[dict]) -> str:
    """SHA-256 of the RFC 8785 (JCS) canonical encoding of the full verified
    chain (root first, leaf last), lowercase hex. Lets a party already
    holding (or able to refetch) the same documents confirm independently
    that the bridge verified exactly these — profile SS5."""
    return hashlib.sha256(rfc8785.dumps(list(chain_docs))).hexdigest()


def build_vaid_claim(leaf: dict, chain_docs: list[dict]) -> dict:
    """The ``vaid`` claim (profile SS5): the leaf's own identity and
    authority, plus a hash an auditor can check the verified chain against."""
    return {
        "vaid_id": leaf["vaid_id"],
        "trust_domain": leaf["trust_domain"],
        # Entries are OBJECTS since ADR-0009, so `list(...)` alone would
        # copy the list and alias every entry, letting a caller that edits
        # the returned claim reach into the verified leaf. Copying each
        # entry keeps this a snapshot, as it was when entries were strings.
        "scope_boundary": [dict(entry) for entry in leaf["scope_boundary"]],
        "capability_set": list(leaf["capability_set"]),
        "chain_sha256": chain_sha256(chain_docs),
    }


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jkt_from_public_key(public_key: bytes) -> str:
    """The **bare** RFC 7638 JWK thumbprint of a raw 32-byte Ed25519 public key,
    base64url, as RFC 7800 SS3.5 ``jkt`` requires.

    Two things make this different from ``vaid_mint.kernel_key_thumbprint``,
    and both are load-bearing:

    1. **No RFC 9278 URI prefix.** ``kernel_key_thumbprint`` returns
       ``urn:ietf:params:oauth:jwk-thumbprint:sha-256:<t>``; RFC 7800's ``jkt``
       is the bare ``<t>``. Emitting the URI form here would produce a ``cnf``
       no RFC 7800 verifier matches, and the mismatch presents as a plain
       authorization failure with nothing naming the cause.
    2. **It is computed over a DIFFERENT key** — see :func:`build_cnf`.

    The canonicalization itself is delegated to ``rfc8785``, exactly as
    ``kernel_key_thumbprint`` does and for the same reason: RFC 7638's
    substance is "required members only, lexicographic, no whitespace", and for
    an OKP key the required members are ``crv``, ``kty``, ``x`` (RFC 8037 SS2),
    which is precisely what JCS produces for that object. Only the three-member
    JWK is written here.

    Pinned in the tests against the published **RFC 8037 Appendix A.3**
    thumbprint vector, so it is checked against the standard and not only
    against the other implementations in this estate.
    """
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64url(bytes(public_key))}
    return _b64url(hashlib.sha256(rfc8785.dumps(jwk)).digest())


def build_cnf(leaf: dict) -> dict:
    """RFC 7800 ``cnf`` for the issued JWT, from the **leaf VAID's own key**
    (profile SS6).

    This is what stops the issued token being a bearer credential. Without it
    every mitigation in profile SS7 is a *lifetime* control -- a 5-minute TTL,
    ``exp`` bounded by the leaf, revocation re-checked per exchange -- and each
    one bounds the window rather than closing it. ``cnf.jkt`` makes the token
    sender-constrained: a holder must prove possession of the same private key
    the leaf VAID was minted against.

    **The key is the LEAF's ``public_key_der``, never the kernel key.** This is
    the trap worth stating at the call site rather than in a document nobody
    reads next to the code. ``kernel_key_thumbprint`` is right there on every
    VAID document and is the *issuer's* signing key: a ``cnf.jkt`` naming it is
    satisfied by every agent in the trust domain at once -- not bound at all,
    while looking bound, and green in any test that only checks the claim is
    present.

    **The encodings differ, deliberately** (encoding.md E.4 vs E.16).
    ``public_key_der`` is a JSON **array of integers 0-255** -- the name is
    historical and does not mean DER -- while an RFC 7638 JWK's key material is
    **base64url**. ``bytes(...)`` is the whole conversion, and getting it wrong
    is the silent failure: a well-formed ``cnf.jkt`` over the wrong bytes.

    No new input and no new trust anchor: by the time this is called the leaf
    has been verified authentic, kernel-signed and in-chain, so the key is one
    the bridge has already checked rather than one the presenter asserted.
    """
    return {"jkt": jkt_from_public_key(bytes(leaf["public_key_der"]))}
