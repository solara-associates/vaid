"""The gate-passed third-party library must agree with us, byte for byte.

This is the test that decides whether adopting RFC 9421 actually bought
anything. Everything else in this package proves we agree with *ourselves*
across three languages, plus one appendix vector proving we agree with the
RFC. Neither of those tells you that the library a partner will `pip install`
produces bytes our verifier accepts.

#260 §7.7 states the gap precisely: *"four libraries independently agreeing
with RFC 9421 Appendix B is strong evidence and is **not** the same as four
libraries agreeing with each other on **our** covered-component set."*

It is also the test that found the parameter order was wrong. #260 §3.3 drew
``created;nonce;keyid;alg``; pyauth emits ``created;keyid;alg;nonce`` and
offers the caller no way to change it. Signing in the proposal's order would
have meant no partner could use the recommended Python library at all, and the
symptom would have been ``401 proof of possession failed`` with no diagnostic
— on every request, for every Python partner.

**No skipping.** The library is a hard test dependency. A test that quietly
skips when an optional import is missing reports a pass over nothing, which is
exactly the state in which this divergence returns unnoticed.
"""

from __future__ import annotations

import base64
import datetime
import json
from importlib.resources import files

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from http_message_signatures import (
    HTTPMessageSigner,
    HTTPSignatureKeyResolver,
    algorithms,
)

from vaid_pop import rfc9421

VECTOR = json.loads(
    files("vaid_pop").joinpath("vectors/request_sig_rfc9421_v1.json").read_text()
)
CASE = VECTOR["cases"]["synthera_request_no_query"]


class _FixedKey(HTTPSignatureKeyResolver):
    def __init__(self, sk: Ed25519PrivateKey) -> None:
        self._sk = sk

    def resolve_private_key(self, key_id: str):
        return self._sk

    def resolve_public_key(self, key_id: str):
        return self._sk.public_key()


def _signed_by_the_library() -> requests.PreparedRequest:
    """Sign the vector's own case with pyauth, from the vector's own seed."""
    seed = bytes.fromhex(CASE["ed25519"]["private_key_seed_hex"])
    sk = Ed25519PrivateKey.from_private_bytes(seed)

    req = CASE["request"]
    body = base64.b64decode(req["body_b64"])
    headers = {
        name: value
        for name, value in req["headers"]
        # The library computes Content-Digest itself from `body=`; handing it
        # ours as well would prove only that we can echo a header.
        if name != rfc9421.HEADER_CONTENT_DIGEST
    }
    url = f"https://{req['authority']}{req['path']}"
    prepared = requests.Request(req["method"], url, data=body, headers=headers).prepare()

    params = CASE["signature_params"]
    HTTPMessageSigner(
        signature_algorithm=algorithms.ED25519, key_resolver=_FixedKey(sk)
    ).sign(
        prepared,
        key_id=params["keyid"],
        created=datetime.datetime.fromtimestamp(params["created"], datetime.timezone.utc),
        nonce=params["nonce"],
        label="sig1",
        covered_component_ids=tuple(CASE["covered_components"]),
        body=body,
    )
    return prepared


def test_the_library_produces_the_frozen_signature_byte_for_byte():
    """THE interop assertion. If this fails, a Python partner cannot sign."""
    prepared = _signed_by_the_library()
    assert prepared.headers["Signature"] == CASE["signature_header"], (
        "pyauth's signature diverged from the frozen vector — a partner using "
        "the recommended library would get 401 on every request"
    )


def test_the_library_produces_the_frozen_signature_input_byte_for_byte():
    """Checked separately, and before the signature in practice.

    A signature mismatch cannot say WHICH of nine canonicalization rules went
    wrong. The `Signature-Input` is the one line where a parameter-order
    divergence is readable at a glance, and parameter order is exactly what
    went wrong here once already.
    """
    prepared = _signed_by_the_library()
    assert prepared.headers["Signature-Input"] == CASE["signature_input_header"]


def test_the_library_computes_the_same_content_digest_we_do():
    """RFC 9530, independently derived on both sides."""
    prepared = _signed_by_the_library()
    body = base64.b64decode(CASE["request"]["body_b64"])
    assert prepared.headers["Content-Digest"] == rfc9421.content_digest_sha256(body)
    assert rfc9421.verify_content_digest(prepared.headers["Content-Digest"], body)


def test_our_verifier_accepts_a_request_the_library_signed():
    """End to end in the direction that matters: THEM signing, US verifying.

    The three tests above compare strings. This one runs our actual verify
    path over the library's output, so a divergence in how we *read* a
    signature — rather than how we build a base — cannot pass unnoticed.
    """
    prepared = _signed_by_the_library()
    body = base64.b64decode(CASE["request"]["body_b64"])
    req = CASE["request"]

    presented = rfc9421.parse_signature_input(prepared.headers["Signature-Input"])
    assert presented is not None, "we must be able to parse what the library emits"
    assert list(presented.components) == CASE["covered_components"]

    signature = rfc9421.parse_signature(prepared.headers["Signature"], presented.label)
    assert signature is not None

    ctx = rfc9421.RequestContext(
        method=req["method"],
        authority=req["authority"],
        path=req["path"],
        query=req["query"],
    )
    ctx.with_header(rfc9421.HEADER_CONTENT_DIGEST, prepared.headers["Content-Digest"])
    for name, value in req["headers"]:
        if name != rfc9421.HEADER_CONTENT_DIGEST:
            ctx.with_header(name, value)

    seed = bytes.fromhex(CASE["ed25519"]["private_key_seed_hex"])
    public_key = Ed25519PrivateKey.from_private_bytes(seed).public_key()

    assert rfc9421.verify_request(
        CASE["covered_components"], ctx, presented.params, public_key, signature
    ), "our verifier must accept a request the recommended library signed"


def test_the_frozen_parameter_order_is_the_one_the_library_emits():
    """Pin the ORDER itself, not just the bytes that happen to encode it.

    Stated as its own assertion so that a future change to our emission order
    fails with a message naming the cause, rather than as an opaque signature
    mismatch three tests up.
    """
    prepared = _signed_by_the_library()
    input_value = prepared.headers["Signature-Input"]
    positions = [
        input_value.index(";created="),
        input_value.index(";keyid="),
        input_value.index(";alg="),
        input_value.index(";nonce="),
    ]
    assert positions == sorted(positions), (
        "pyauth emits created, keyid, alg, nonce and cannot be told otherwise; "
        f"our frozen order must match it. Got: {input_value}"
    )


# ── authority_from_url ────────────────────────────────────────────────────────
#
# Lives in this file because the rule it implements is §2.2.3's, and §2.2.3 is
# what the library above agrees with us about. A caller that got this wrong
# would produce a signature naming `host:443` where every verifier derives
# `host`, and the symptom is a 401 with nothing naming the port.


def test_authority_from_url_omits_the_default_port():
    from vaid_pop.rfc9421 import authority_from_url

    assert authority_from_url("https://edge.example") == "edge.example"
    assert authority_from_url("https://edge.example:443") == "edge.example"
    assert authority_from_url("http://edge.example:80") == "edge.example"


def test_authority_from_url_keeps_a_non_default_port():
    """A local harness binds 127.0.0.1:8080, and that port IS part of the
    authority the client addressed — dropping it would make every local test
    sign for a host it did not call."""
    from vaid_pop.rfc9421 import authority_from_url

    assert authority_from_url("https://edge.example:8443") == "edge.example:8443"
    assert authority_from_url("http://127.0.0.1:8080") == "127.0.0.1:8080"


def test_authority_from_url_lowercases_the_host_and_ignores_path_and_query():
    from vaid_pop.rfc9421 import authority_from_url

    assert authority_from_url("https://EDGE.Example/policy/evaluate?q=1") == "edge.example"
