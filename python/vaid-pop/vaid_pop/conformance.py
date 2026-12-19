"""Packaged cross-language PoP conformance check — the firewall, shipped in the wheel.

This module is the externally-consumable form of the conformance gate. Unlike the
repo test suite under ``tests/`` (which does not ship in the wheel), this lives
*inside* the installed package, so a consumer who has only ``pip install
vaid-pop`` — no repo checkout — can prove the signer they installed reproduces
the frozen cross-language vector byte-for-byte:

    python -m vaid_pop.conformance      # exit 0 = PASS, 1 = BLOCKER
    vaid-pop-conformance                # same, via the console entry point

Programmatically::

    from vaid_pop.conformance import run
    run()  # raises ConformanceError on any divergence; returns the vector on PASS

The vector it checks against is the one bundled with the signer
(``vaid_pop/vectors/operator_pop_v1.json``) — the firewall is only real if a
consumer runs it against the exact bytes the installed signer was proven against.
The Rust client (``vaid-client``) asserts the identical vector; the repo-level
``pop-conformance`` job proves Rust output == Python output == vector.
"""

from __future__ import annotations

import base64
import hashlib
import json
from importlib.resources import files

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from vaid_pop import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    RequestSigner,
    canonical_request_signing_bytes,
)


from cryptography.hazmat.primitives.serialization import (
    Encoding as _RAW_ENC_CLS,
    PublicFormat as _RAW_PUB_CLS,
)

_RAW_ENCODING = _RAW_ENC_CLS.Raw
_RAW_PUBLIC_FORMAT = _RAW_PUB_CLS.Raw


class ConformanceError(AssertionError):
    """A cross-language byte-identity divergence — a hard BLOCKER, never ship-anyway."""


def load_vector() -> dict:
    """The operator-PoP conformance vector bundled with the installed package."""
    data = files("vaid_pop").joinpath("vectors/operator_pop_v1.json").read_text()
    return json.loads(data)


def load_completion_vector() -> dict:
    """The completion-record conformance vector bundled with the installed package."""
    data = files("vaid_pop").joinpath("vectors/completion_v1.json").read_text()
    return json.loads(data)


def load_rfc9421_vector() -> dict:
    """The RFC 9421 request-signing vector bundled with the installed package."""
    data = files("vaid_pop").joinpath("vectors/request_sig_rfc9421_v1.json").read_text()
    return json.loads(data)


def _rfc9421_case(case: dict):
    """Rebuild one case's context and parameters from the vector."""
    from vaid_pop.rfc9421 import RequestContext, SignatureParams

    req = case["request"]
    ctx = RequestContext(
        method=req["method"],
        authority=req["authority"],
        path=req["path"],
        # `null` and `""` are DIFFERENT messages under §2.2.7; the vector's
        # JSON null is the absent-query case.
        query=req.get("query"),
    )
    for name, value in req.get("headers", []):
        ctx.with_header(name, value)
    p = case["signature_params"]
    params = SignatureParams(
        created=p["created"],
        nonce=p.get("nonce"),
        keyid=p.get("keyid"),
        alg=p.get("alg"),
    )
    return case["covered_components"], ctx, params


def check_rfc9421_bases(v: dict) -> None:
    """THE SIGNATURE BASE, byte for byte, for every case.

    Checked separately from the signature and BEFORE it, because a signature
    mismatch names no cause: it cannot distinguish a wrong `@query` rule from a
    wrong parameter order from a wrong key. A base-string diff names the line.
    """
    from vaid_pop.rfc9421 import signature_base

    cases = v.get("cases") or {}
    if not cases:
        raise ConformanceError("RFC 9421 vector has zero cases — BLOCKER")
    for name, case in cases.items():
        components, ctx, params = _rfc9421_case(case)
        got = signature_base(components, ctx, params)
        want = case["signature_base"]
        if got != want:
            raise ConformanceError(
                f"{name}: signature base diverged from the frozen vector — BLOCKER\n"
                f"  got    = {got!r}\n  vector = {want!r}"
            )


def check_rfc9421_signatures(v: dict) -> None:
    """The deterministic Ed25519 signature over each base, from the case's seed.

    For `rfc9421_appendix_b26` the expected bytes are the RFC's OWN, so that
    case is the only one here measuring us against the standard rather than
    against our own encoder. Its absence is a BLOCKER in itself.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from vaid_pop.rfc9421 import signature_base

    cases = v.get("cases") or {}
    saw_appendix = False
    for name, case in cases.items():
        components, ctx, params = _rfc9421_case(case)
        seed = bytes.fromhex(case["ed25519"]["private_key_seed_hex"])
        sk = Ed25519PrivateKey.from_private_bytes(seed)
        pub = sk.public_key().public_bytes(
            _RAW_ENCODING, _RAW_PUBLIC_FORMAT
        )
        want_pub = case["ed25519"]["public_key_hex"]
        if pub.hex() != want_pub:
            raise ConformanceError(
                f"{name}: public key derived from the frozen seed diverged — BLOCKER\n"
                f"  got    = {pub.hex()}\n  vector = {want_pub}"
            )

        base = signature_base(components, ctx, params)
        # Over the base ITSELF. Pre-hashing produces a valid signature over the
        # wrong bytes; that is the whole reason this vector exists.
        sig = sk.sign(base.encode("ascii"))

        if "signature_hex" in case["ed25519"]:
            if sig.hex() != case["ed25519"]["signature_hex"]:
                raise ConformanceError(
                    f"{name}: signature diverged from the frozen vector — BLOCKER\n"
                    f"  got    = {sig.hex()}\n  vector = {case['ed25519']['signature_hex']}"
                )
        elif "signature_b64" in case["ed25519"]:
            saw_appendix = True
            got_b64 = base64.b64encode(sig).decode()
            if got_b64 != case["ed25519"]["signature_b64"]:
                raise ConformanceError(
                    f"{name}: signature diverged from the RFC's own bytes — BLOCKER\n"
                    f"  got    = {got_b64}\n  vector = {case['ed25519']['signature_b64']}"
                )
        else:
            raise ConformanceError(f"{name}: case carries no expected signature — BLOCKER")

    if not saw_appendix:
        # A vector that lost its external anchor still passes every self-check,
        # which is exactly the state in which a drift from RFC 9421 goes unseen.
        raise ConformanceError(
            "no case carried the RFC 9421 appendix signature — the vector's only "
            "external anchor is gone — BLOCKER"
        )


def check_rfc9421_content_digest(v: dict) -> None:
    """RFC 9530 Content-Digest agrees with the body each case carries."""
    from vaid_pop.rfc9421 import HEADER_CONTENT_DIGEST, content_digest_sha256

    for name, case in (v.get("cases") or {}).items():
        req = case["request"]
        if "body_b64" in req:
            body = base64.b64decode(req["body_b64"])
        elif "body_utf8" in req:
            body = req["body_utf8"].encode()
        else:
            continue
        declared = next(
            (val for (hn, val) in req.get("headers", []) if hn == HEADER_CONTENT_DIGEST),
            None,
        )
        if declared is not None:
            computed = content_digest_sha256(body)
            if declared != computed:
                raise ConformanceError(
                    f"{name}: Content-Digest does not match the case's own body — BLOCKER\n"
                    f"  header   = {declared}\n  computed = {computed}"
                )


def check_completion(v: dict) -> None:
    """Python JCS + SHA-256 + Ed25519 over the camelCase CompletionRecord reproduce
    the frozen digest + signature, and the AssuranceTier strings match (the enum
    drift guard — the first vector with an enum)."""
    from vaid_pop import AssuranceTier

    digest = canonical_request_signing_bytes(v["input"])
    if digest.hex() != v["digest_sha256_hex"]:
        raise ConformanceError(
            f"completion digest diverged from the frozen vector — BLOCKER\n"
            f"  got    = {digest.hex()}\n  vector = {v['digest_sha256_hex']}"
        )
    seed = bytes.fromhex(v["ed25519"]["private_key_seed_hex"])
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    sig = sk.sign(digest)
    if sig.hex() != v["ed25519"]["signature_hex"]:
        raise ConformanceError(
            f"completion signature diverged from the frozen vector — BLOCKER\n"
            f"  got    = {sig.hex()}\n  vector = {v['ed25519']['signature_hex']}"
        )
    py_tiers = [
        AssuranceTier.SELF_REPORTED.value,
        AssuranceTier.COUNTER_SIGNED.value,
        AssuranceTier.THIRD_PARTY_ATTESTED.value,
    ]
    if py_tiers != v["assurance_tier_strings"]:
        raise ConformanceError(
            f"AssuranceTier strings diverged from the frozen vector — BLOCKER\n"
            f"  got    = {py_tiers}\n  vector = {v['assurance_tier_strings']}"
        )


def check_digest(v: dict) -> None:
    """Python JCS + SHA-256 over the camelCase RequestAuthPayload == frozen digest."""
    digest = canonical_request_signing_bytes(v["input"])
    if digest.hex() != v["digest_sha256_hex"]:
        raise ConformanceError(
            f"canonical digest diverged from the frozen vector — BLOCKER\n"
            f"  got    = {digest.hex()}\n  vector = {v['digest_sha256_hex']}"
        )
    if len(digest) != 32:
        raise ConformanceError(f"digest is {len(digest)} bytes, expected 32")


def check_signature(v: dict) -> None:
    """From the frozen seed, derive the same public key + deterministic signature."""
    seed = bytes.fromhex(v["ed25519"]["private_key_seed_hex"])
    sk = Ed25519PrivateKey.from_private_bytes(seed)

    pub = sk.public_key().public_bytes_raw()
    if pub.hex() != v["ed25519"]["public_key_hex"]:
        raise ConformanceError(
            f"public key diverged — BLOCKER\n"
            f"  got    = {pub.hex()}\n  vector = {v['ed25519']['public_key_hex']}"
        )

    digest = canonical_request_signing_bytes(v["input"])
    sig = sk.sign(digest)
    if sig.hex() != v["ed25519"]["signature_hex"]:
        raise ConformanceError(
            f"signature diverged — BLOCKER\n"
            f"  got    = {sig.hex()}\n  vector = {v['ed25519']['signature_hex']}"
        )
    Ed25519PublicKey.from_public_bytes(pub).verify(sig, digest)  # raises on failure


def check_request_signer(v: dict) -> None:
    """The real signer path: RequestSigner.sign_headers produces the frozen signature
    and a header that verifies against the agent key over the reconstructed digest."""
    from datetime import datetime, timezone

    seed = bytes.fromhex(v["ed25519"]["private_key_seed_hex"])
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pub = sk.public_key()

    inp = v["input"]
    vaid = {"vaid_id": inp["vaidId"], "tenant_id": inp["tenantId"]}
    signer = RequestSigner(vaid=vaid, private_key=sk)

    now = datetime.strptime(inp["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    body = b""  # vector bodySha256 = sha256("")
    headers = signer.sign_headers(
        inp["method"], inp["path"], body, now=now, nonce=inp["clientNonce"]
    )

    if headers[HEADER_TIMESTAMP] != inp["timestamp"]:
        raise ConformanceError("header timestamp diverged — BLOCKER")
    if headers[HEADER_NONCE] != inp["clientNonce"]:
        raise ConformanceError("header nonce diverged — BLOCKER")

    payload = {
        "vaidId": vaid["vaid_id"],
        "method": "POST",
        "path": "/vaid/mint",
        "bodySha256": hashlib.sha256(body).hexdigest(),
        "tenantId": vaid["tenant_id"],
        "timestamp": headers[HEADER_TIMESTAMP],
        "clientNonce": headers[HEADER_NONCE],
    }
    digest = canonical_request_signing_bytes(payload)
    sig = base64.b64decode(headers[HEADER_SIGNATURE])
    if sig.hex() != v["ed25519"]["signature_hex"]:
        raise ConformanceError("header signature diverged — BLOCKER")
    pub.verify(sig, digest)  # raises on failure → header signature is valid


def run() -> dict:
    """Run all firewall checks against the bundled vector. Raises ConformanceError
    on any divergence; returns the vector on PASS."""
    v = load_vector()
    check_digest(v)
    check_signature(v)
    check_request_signer(v)
    check_completion(load_completion_vector())
    r = load_rfc9421_vector()
    check_rfc9421_bases(r)
    check_rfc9421_signatures(r)
    check_rfc9421_content_digest(r)
    return v


# --- pytest discovery (so `pytest --pyargs vaid_pop` runs the firewall) ---


def test_packaged_digest_matches_frozen_vector() -> None:
    check_digest(load_vector())


def test_packaged_signature_matches_frozen_vector() -> None:
    check_signature(load_vector())


def test_packaged_request_signer_matches_frozen_vector() -> None:
    check_request_signer(load_vector())


def test_packaged_completion_matches_frozen_vector() -> None:
    check_completion(load_completion_vector())


def test_packaged_rfc9421_bases_match_frozen_vector() -> None:
    check_rfc9421_bases(load_rfc9421_vector())


def test_packaged_rfc9421_signatures_match_frozen_vector() -> None:
    check_rfc9421_signatures(load_rfc9421_vector())


def test_packaged_rfc9421_content_digest_matches_body() -> None:
    check_rfc9421_content_digest(load_rfc9421_vector())


def main() -> int:
    try:
        v = run()
    except ConformanceError as exc:
        print(f"CROSS-LANGUAGE PoP FIREWALL: MISMATCH — BLOCKER\n{exc}")
        return 1
    c = load_completion_vector()
    r = load_rfc9421_vector()
    # Every vector run() checked is named here. A firewall whose PASS line is
    # silent about a vector it checked invites the reader to assume it did not,
    # and a firewall silent about one it did NOT check is worse.
    cases = sorted((r.get("cases") or {}).keys())
    print(
        "CROSS-LANGUAGE PoP FIREWALL: PASS — installed signer == frozen vectors, "
        "byte-for-byte\n"
        f"  operator   digest    = {v['digest_sha256_hex']}\n"
        f"  operator   signature = {v['ed25519']['signature_hex']}\n"
        f"  completion digest    = {c['digest_sha256_hex']}\n"
        f"  completion signature = {c['ed25519']['signature_hex']}\n"
        f"  rfc9421    cases     = {len(cases)} ({', '.join(cases)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
