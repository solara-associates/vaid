"""``cnf.jkt`` — the issued JWT is sender-constrained, to the LEAF's key.

Before this, every mitigation in profile §7 was a *lifetime* control: a
5-minute default TTL, ``exp`` bounded by the leaf's own expiry, revocation
re-checked per exchange, nothing cached or re-served. Each bounds the window in
which a stolen token is useful; none binds the token to a holder, and the
window is exactly the window in which revocation does not apply.

These tests pin the three things that can go wrong without any of them making
the claim *look* wrong:

1. the thumbprint is over the **leaf's** key, not the kernel's;
2. it is the **bare** RFC 7800 ``jkt``, not the RFC 9278 URI form;
3. the ``public_key_der``-array → base64url conversion is right, pinned against
   RFC 8037's own published vector rather than against our own encoder.
"""

from __future__ import annotations

import base64
import json

import jwt as pyjwt
import pytest

from vaid_jwt_bridge import ExchangeRequest, Issued, exchange
from vaid_jwt_bridge.claims import build_cnf, jkt_from_public_key

# ── RFC 8037 Appendix A.3, read from the RFC, not recalled ───────────────────
#
# Sourced from https://www.rfc-editor.org/rfc/rfc8037.txt, sha256
# f14347f9d8eead78ef6e7a1ea3d795d35d664033095a76a80fcd567904aaedaa.
#
# This is the ONLY assertion in this file whose expected value was produced by
# someone other than us. Everything else here proves we are self-consistent;
# this proves we are RFC 7638-correct. encoding.md E.16 asks for exactly this:
# "pinned against the published RFC 8037 Appendix A.3 thumbprint vector, not
# only against the other implementations."
RFC8037_A3_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
RFC8037_A3_SHA256_HEX = "90facafea9b1556698540f70c0117a22ea37bd5cf3ed3c47093c1707282b4b89"
RFC8037_A3_THUMBPRINT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_jkt_reproduces_the_rfc8037_appendix_a3_vector():
    """The external anchor. A pass means we agree with RFC 7638/8037."""
    public_key = _b64url_decode(RFC8037_A3_X)
    assert len(public_key) == 32
    assert jkt_from_public_key(public_key) == RFC8037_A3_THUMBPRINT


def test_the_rfc8037_vectors_own_hash_is_what_we_hash_to():
    """Belt and braces on the step between canonicalization and base64url.

    If the canonical JWK bytes were wrong, the thumbprint above would fail and
    name no cause. Asserting the intermediate SHA-256 separates "we
    canonicalized wrong" from "we base64url'd wrong".
    """
    import hashlib

    import rfc8785

    jwk = {"crv": "Ed25519", "kty": "OKP", "x": RFC8037_A3_X}
    assert hashlib.sha256(rfc8785.dumps(jwk)).hexdigest() == RFC8037_A3_SHA256_HEX


def test_jkt_is_the_bare_thumbprint_and_not_the_rfc9278_uri():
    """RFC 7800 §3.5's ``jkt`` is the bare value.

    ``vaid_mint.kernel_key_thumbprint`` returns the RFC 9278 URI form, and it
    is the obvious function to reach for. Emitting that here would produce a
    ``cnf`` no RFC 7800 verifier matches, and the mismatch presents as a plain
    authorization failure with nothing naming the cause.
    """
    from vaid_mint.issuer_identity import kernel_key_thumbprint

    public_key = _b64url_decode(RFC8037_A3_X)
    bare = jkt_from_public_key(public_key)
    uri = kernel_key_thumbprint(public_key)

    assert not bare.startswith("urn:")
    assert ":" not in bare
    assert uri.endswith(bare), "the two must agree on the thumbprint itself"
    assert uri != bare


def test_cnf_is_over_the_leaf_key_and_not_the_kernel_key(three_hop_chain):
    """THE trap this claim exists to avoid.

    ``kernel_key_thumbprint`` is a field on every VAID document, sitting right
    next to the key we actually want. A ``cnf.jkt`` naming the *issuer's*
    signing key is satisfied by every agent in the trust domain at once — not
    bound at all, while looking bound, and green in any test that only asserts
    ``cnf`` is present. So this asserts the two are different AND that we chose
    the leaf's.
    """
    _root, _child, leaf = three_hop_chain

    cnf = build_cnf(leaf)
    expected = jkt_from_public_key(bytes(leaf["public_key_der"]))

    assert cnf == {"jkt": expected}

    kernel_thumbprint = leaf["kernel_key_thumbprint"]
    assert cnf["jkt"] not in kernel_thumbprint, (
        "cnf.jkt must not be the kernel key's thumbprint — that binds the token "
        "to the issuer, which every agent in the trust domain shares"
    )


def test_cnf_differs_per_hop_because_each_hop_holds_its_own_key(three_hop_chain):
    """A binding that were somehow shared across the chain would bind nothing.

    The root is minted without BYO (the service holds its key); child and leaf
    carry distinct fixed seeds. Child and leaf must therefore get distinct
    confirmations.
    """
    _root, child, leaf = three_hop_chain
    assert build_cnf(child) != build_cnf(leaf)


def test_the_issued_jwt_carries_cnf_jkt_for_the_leaf(
    three_hop_chain, trusted_keys, vouching_revocation, eddsa_signer, verification_now
):
    """End to end, read back out of the signed token by an INDEPENDENT library.

    Decoding with PyJWT rather than inspecting the claims dict is the same
    discipline the EdDSA round-trip test uses: it proves the claim survives
    into the artifact an audience actually receives.
    """
    root, child, leaf = three_hop_chain

    result = exchange(
        ExchangeRequest(leaf=leaf, chain=(root, child), audience="https://api.example.com"),
        keys=trusted_keys,
        revocation=vouching_revocation,
        issuer="https://bridge.example.com",
        signer=eddsa_signer,
        now=verification_now,
    )
    assert isinstance(result, Issued)

    from vaid_jwt_bridge import KeyRing

    jwks = KeyRing([eddsa_signer]).jwks()
    signing_key = pyjwt.PyJWK.from_json(json.dumps(jwks["keys"][0]))
    decoded = pyjwt.decode(
        result.access_token,
        key=signing_key,
        algorithms=["EdDSA"],
        audience="https://api.example.com",
        issuer="https://bridge.example.com",
    )

    assert "cnf" in decoded, "an issued token with no cnf is a bearer token"
    assert decoded["cnf"] == {"jkt": jkt_from_public_key(bytes(leaf["public_key_der"]))}
    # `cnf` is a confirmation, not an identity restatement: it must carry the
    # key thumbprint and nothing else that invites a verifier to match on the
    # wrong member.
    assert set(decoded["cnf"]) == {"jkt"}


def test_a_leaf_whose_key_differs_by_one_byte_gets_a_different_cnf(three_hop_chain):
    """The conversion is where this fails silently (encoding.md E.4 vs E.16).

    ``public_key_der`` is a JSON array of integers 0–255; an RFC 7638 JWK's
    key material is base64url. A conversion that dropped or reordered bytes
    would still produce a well-formed thumbprint over the wrong key. A
    one-byte perturbation must move the output.
    """
    _root, _child, leaf = three_hop_chain
    original = bytes(leaf["public_key_der"])

    perturbed = bytearray(original)
    perturbed[0] ^= 0x01
    assert jkt_from_public_key(original) != jkt_from_public_key(bytes(perturbed))


def test_the_array_form_and_the_bytes_form_agree(three_hop_chain):
    """``bytes(list_of_ints)`` is the whole conversion — pinned, because it is
    the single line between VAID's encoding and RFC 7638's."""
    _root, _child, leaf = three_hop_chain
    as_array = leaf["public_key_der"]

    assert isinstance(as_array, (list, bytes, bytearray))
    if isinstance(as_array, list):
        assert all(isinstance(b, int) and 0 <= b <= 255 for b in as_array)
    assert jkt_from_public_key(bytes(as_array)) == build_cnf(leaf)["jkt"]


@pytest.mark.parametrize("bad_length", [31, 33, 0])
def test_a_key_of_the_wrong_length_still_produces_a_thumbprint_and_that_is_why_the_caller_must_not_choose_the_key(
    bad_length,
):
    """An honest negative result, recorded rather than hidden.

    RFC 7638 is a canonicalization, not a validator: it will happily hash a
    JWK whose ``x`` is not a valid Ed25519 point. So this function cannot be
    the thing that rejects a bad key, and nothing here should imply it is.

    What makes that safe is the CALL SITE, not this function: ``build_cnf``
    reads ``public_key_der`` off a leaf the bridge has already verified as
    authentic, kernel-signed and in-chain. The governing discipline from
    ``headless-edge/src/identity.rs`` applies — the thumbprint is computed from
    a key we verified, never accepted as an assertion about one.
    """
    assert jkt_from_public_key(b"\x07" * bad_length)
