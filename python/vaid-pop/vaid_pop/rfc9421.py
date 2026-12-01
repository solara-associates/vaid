"""RFC 9421 HTTP Message Signatures, with RFC 9530 ``Content-Digest``, Ed25519.

The Python half of the per-request signing scheme introduced in ``vaid-pop``
0.3.0. It mirrors ``crates/vaid-pop/src/rfc9421.rs`` rule for rule, and the two
are held in agreement by ``vectors/request_sig_rfc9421_v1.json`` — not by
review.

The one behavioural difference that matters
-------------------------------------------
The custom scheme in :mod:`vaid_pop.signer` signs ``SHA-256(JCS(payload))``, a
32-byte digest, with pure Ed25519. **RFC 9421 with ``alg="ed25519"`` signs the
signature base string itself**, with no pre-hash: Ed25519 already hashes
internally (SHA-512 over the message), so pre-hashing yields a perfectly valid
Ed25519 signature over the wrong bytes. That failure is indistinguishable from
a wrong key and has no diagnostic signal — it presents as
``401 proof of possession failed`` and nothing more.

RFC 9421 Appendix B.2.6 is what makes it detectable, and it is in the vector.

Why this is hand-written when a vetted library exists
-----------------------------------------------------
The s941 supply-chain gate passed ``http-message-signatures`` (pyauth) 3.0.0
for Python, and the **client signer** uses it. This module is the *reference
primitive* the frozen vector pins, and it is deliberately dependency-free for
the same reason this package has only two runtime dependencies: the firewall a
partner runs to prove their signer agrees with ours must not itself be able to
drift. Having both — our reference and the third-party library — asserted
against one vector is the property #260 §7.7 asks for: four libraries agreeing
with RFC 9421 Appendix B is not the same as agreeing with each other on *our*
covered-component set.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from typing import Iterable, Sequence

__all__ = [
    "ALG_ED25519",
    "C_AUTHORITY",
    "C_METHOD",
    "C_PATH",
    "C_QUERY",
    "HEADER_CONTENT_DIGEST",
    "HEADER_SIGNATURE",
    "HEADER_SIGNATURE_INPUT",
    "Rfc9421Error",
    "RequestContext",
    "SignatureParams",
    "SYNTHERA_COMPONENTS",
    "authority_from_url",
    "content_digest_sha256",
    "is_normal_form_path",
    "normalise_path",
    "parse_signature",
    "parse_signature_input",
    "sign_request",
    "signature_base",
    "signature_params_value",
    "verify_content_digest",
    "verify_request",
]

ALG_ED25519 = "ed25519"

HEADER_SIGNATURE_INPUT = "signature-input"
HEADER_SIGNATURE = "signature"
HEADER_CONTENT_DIGEST = "content-digest"

C_METHOD = "@method"
C_AUTHORITY = "@authority"
C_PATH = "@path"
C_QUERY = "@query"

#: The SYNTHERA covered-component set, in signing order (ADR-0046 §3).
SYNTHERA_COMPONENTS: tuple[str, ...] = (
    C_METHOD,
    C_AUTHORITY,
    C_PATH,
    C_QUERY,
    "content-digest",
    "x-synthera-vaid",
    "x-synthera-tenant",
)


class Rfc9421Error(ValueError):
    """Anything that prevents a signature base from being produced.

    Every one of these fails the algorithm immediately and outputs no base, as
    RFC 9421 §2.5 requires: a partial base must never be signed or verified.
    """


@dataclass(frozen=True)
class SignatureParams:
    """The RFC 9421 signature parameters, in the order they are emitted.

    **The order is wire-visible and therefore frozen**: ``created``, ``keyid``,
    ``alg``, ``nonce``. The parameters are serialized into the signed
    ``@signature-params`` line, so reordering them changes every signature.

    Why this order: RFC 9421 does not mandate one, so interoperability with
    the libraries a partner actually uses decides it. Measured, not assumed —
    **``http-message-signatures`` (pyauth) 3.0.0 emits exactly this order and
    offers no way to change it**, while the TypeScript library takes the order
    as an explicit list. One fixed and one flexible means the fixed one wins.
    Our output over the ``synthera_request_no_query`` case is byte-identical
    to pyauth's.

    All but ``created`` are optional, and an absent one emits nothing at all.
    That is not tidiness: RFC 9421 Appendix B.2.6 carries ``created`` and
    ``keyid`` and neither ``alg`` nor ``nonce``, so an implementation that
    unconditionally emits all four cannot reproduce the RFC's own vector.
    """

    created: int
    keyid: str | None = None
    alg: str | None = None
    nonce: str | None = None

    @classmethod
    def synthera(cls, created: int, nonce: str, keyid: str) -> "SignatureParams":
        """The parameter set a SYNTHERA request carries: all four, ``alg`` fixed."""
        return cls(created=created, keyid=keyid, alg=ALG_ED25519, nonce=nonce)


@dataclass
class RequestContext:
    """The parts of a request the derived components are read from.

    ``headers`` holds **lowercased** field names, one entry per field instance
    in message order. Multiple instances of one field are combined per §2.1:
    each value stripped, then joined with ``", "``.
    """

    method: str
    authority: str
    path: str
    #: The query string **without** its leading ``?``. ``None`` and ``""`` are
    #: different messages and produce different component values (§2.2.7).
    query: str | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)

    def with_header(self, name: str, value: str) -> "RequestContext":
        """Add one field instance. Call twice for a field sent twice."""
        self.headers.append((name.lower(), value))
        return self

    def field_value(self, name: str) -> str | None:
        """The §2.1 component value for a field, or ``None`` if absent.

        Absent is ``None``, never ``""`` — a covered component naming a field
        the message does not carry is an error, because otherwise the base
        silently covers the empty string and a verifier that also lacks the
        field agrees with the signer about nothing.
        """
        values = [v.strip() for (n, v) in self.headers if n == name]
        if not values:
            return None
        return ", ".join(values)


def authority_from_url(base_url: str) -> str:
    """The ``@authority`` component value for a URL (§2.2.3).

    Lowercased host, and the **default port omitted** — §2.2.3 normalises per
    RFC 9110 §4.2.3, so a signer that named ``host:443`` where the verifier
    derives ``host`` fails with no diagnostic.

    This lives here, with the other component rules, because it IS one. It was
    briefly copied into five callers (the acceptance script, three framework
    integrations and a probe) before that became obvious; five copies of a
    normalisation rule is five places for it to drift from the verifier.
    """
    from urllib.parse import urlsplit

    parsed = urlsplit(base_url)
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default = {"https": 443, "http": 80}.get(parsed.scheme)
    if port is None or port == default:
        return host
    return f"{host}:{port}"


def normalise_path(path: str) -> str:
    """RFC 3986 §5.2.4 syntax-based normal form of a path, for ``@path`` (§2.2.6).

    Two things this does **not** do, both deliberate:

    - **It does not percent-decode.** §2.2.6 takes path components "before
      decoding any percent-encoded octets", under the simple string comparison
      rules of RFC 3986 §6.2.1. Decoding here would make ``%2F`` and ``/`` the
      same covered value, which they are not.
    - **It does not collapse ``//``.** An empty path segment is significant in
      RFC 3986. GCP's external ALB *does* collapse it, which is a property of
      that hop; a signer that pre-collapsed to match it would hand the caller a
      signature over a path they did not ask for.
    """
    if path == "":
        return "/"

    segments = path.split("/")
    if "." not in segments and ".." not in segments:
        # Nothing to remove. Returning the input unchanged is what keeps
        # percent-encoding and empty segments untouched.
        return path

    last = len(segments) - 1
    out: list[str] = []
    for i, seg in enumerate(segments):
        if seg == ".":
            # Contributes nothing, except that a trailing "." leaves the path
            # ending in a slash (§5.2.4 step 2B).
            if i == last:
                out.append("")
        elif seg == "..":
            # Step 2C. out[0] is the empty segment before an absolute path's
            # leading "/" and is never popped, so a path cannot climb above the
            # root.
            if len(out) > 1:
                out.pop()
            if i == last:
                out.append("")
        else:
            out.append(seg)

    joined = "/".join(out)
    return joined if joined else "/"


def is_normal_form_path(path: str) -> bool:
    """True iff ``path`` already equals what :func:`normalise_path` produces."""
    return normalise_path(path) == path


def _sf_string(value: str, what: str) -> str:
    """RFC 8941 sf-string: the value in double quotes, ``\\`` and ``"`` escaped.

    Rejects anything that cannot appear in an sf-string rather than lossily
    encoding it.
    """
    if not value.isascii() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise Rfc9421Error(f"value for {what} is not representable as an RFC 8941 sf-string")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def signature_params_value(components: Sequence[str], params: SignatureParams) -> str:
    """The ``Signature-Input`` value for one label and — identically — the
    component value of the ``@signature-params`` line (§2.3).

    One function, so the header a signer sends and the bytes it signed cannot
    disagree.
    """
    inner = " ".join(_sf_string(c, "component name") for c in components)
    out = f"({inner});created={params.created}"
    # Frozen order: created, keyid, alg, nonce. See SignatureParams.
    if params.keyid is not None:
        out += f";keyid={_sf_string(params.keyid, 'keyid')}"
    if params.alg is not None:
        out += f";alg={_sf_string(params.alg, 'alg')}"
    if params.nonce is not None:
        out += f";nonce={_sf_string(params.nonce, 'nonce')}"
    return out


def signature_base(
    components: Sequence[str], ctx: RequestContext, params: SignatureParams
) -> str:
    """Build the RFC 9421 §2.5 signature base.

    One line per covered component, each terminated by LF, then the
    ``@signature-params`` line with **no** trailing LF.
    """
    seen: set[str] = set()
    lines: list[str] = []

    for name in components:
        if name in seen:
            raise Rfc9421Error(
                f"component identifier {name!r} appears more than once in the covered components"
            )
        seen.add(name)

        if name == C_METHOD:
            value = ctx.method
        elif name == C_AUTHORITY:
            value = ctx.authority
        elif name == C_PATH:
            value = normalise_path(ctx.path)
        elif name == C_QUERY:
            # §2.2.7: the entire query including the leading '?'; absent from
            # the message, the value is the '?' alone.
            value = f"?{ctx.query}" if ctx.query is not None else "?"
        elif name.startswith("@"):
            raise Rfc9421Error(f"unsupported derived component {name!r}")
        else:
            resolved = ctx.field_value(name)
            if resolved is None:
                raise Rfc9421Error(
                    f"covered component {name!r} names a field that is not present on the message"
                )
            value = resolved

        lines.append(f"{_sf_string(name, 'component name')}: {value}")

    lines.append('"@signature-params": ' + signature_params_value(components, params))
    return "\n".join(lines)


def content_digest_sha256(body: bytes) -> str:
    """The RFC 9530 §2 ``Content-Digest`` field value: ``sha-256=:<b64>:``.

    Always emitted for a request that has a body, including an empty one — the
    digest of an empty body is a real digest, and omitting the field for an
    empty body would let a body be added to a signed request whose covered
    components did not mention one.
    """
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def verify_content_digest(field_value: str, body: bytes) -> bool:
    """Verify an RFC 9530 ``Content-Digest`` value against the body received.

    Only ``sha-256`` is accepted, as an exact single-member serialization. A
    dictionary with more than one member is refused rather than parsed loosely:
    loose parsing here is how a second digest member gets ignored.

    This is a **separate check from the signature**. The signature covers the
    ``content-digest`` *field value*; only this ties that value to the bytes. A
    verifier that checks the signature and not the digest has bound itself to a
    claim about the body rather than to the body.
    """
    return field_value.strip() == content_digest_sha256(body)


def sign_request(
    label: str,
    components: Sequence[str],
    ctx: RequestContext,
    params: SignatureParams,
    private_key,
) -> tuple[str, str]:
    """Sign a request under RFC 9421 with Ed25519.

    ``private_key`` is a ``cryptography`` ``Ed25519PrivateKey``. Returns the
    ``(Signature-Input, Signature)`` field values for ``label``.
    """
    base = signature_base(components, ctx, params)
    # Over the base ITSELF — no pre-hash. See the module docstring.
    sig = private_key.sign(base.encode("ascii"))
    return (
        f"{label}={signature_params_value(components, params)}",
        f"{label}=:{base64.b64encode(sig).decode()}:",
    )


def verify_request(
    components: Sequence[str],
    ctx: RequestContext,
    params: SignatureParams,
    public_key,
    signature: bytes,
) -> bool:
    """Verify an RFC 9421 Ed25519 signature over a reconstructed base.

    The caller passes the covered component set and parameters it **expects**,
    and this recomputes the base from the message actually received. It does not
    read the covered component list out of the presented ``Signature-Input`` and
    trust it: a verifier that signs whatever the presenter says it signed
    verifies nothing. Use :func:`parse_signature_input` to read the presented
    values and compare them against policy first.

    A forged signature is ``False``, never an exception.
    """
    from cryptography.exceptions import InvalidSignature

    base = signature_base(components, ctx, params)
    try:
        public_key.verify(signature, base.encode("ascii"))
    except InvalidSignature:
        return False
    return True


@dataclass(frozen=True)
class PresentedSignatureInput:
    """What a presented ``Signature-Input`` says, before any of it is trusted."""

    label: str
    components: tuple[str, ...]
    params: SignatureParams


def parse_signature_input(field_value: str) -> PresentedSignatureInput | None:
    """Parse a single-signature ``Signature-Input`` value, or ``None``.

    Deliberately narrow: exactly one signature, the four parameters this module
    emits, no component parameters. A message carrying anything else is refused
    rather than partially understood — the covered set is a security decision,
    and a parser that skips what it does not recognise makes it silently.
    """
    text = field_value.strip()
    label, _, rest = text.partition("=")
    if not _:
        return None
    rest = rest.strip()
    if not rest.startswith("("):
        return None
    close = rest.find(")")
    if close < 0:
        return None

    components: list[str] = []
    for tok in rest[1:close].split():
        if len(tok) < 2 or not tok.startswith('"') or not tok.endswith('"'):
            return None
        inner = tok[1:-1]
        if '"' in inner or "\\" in inner:
            return None
        components.append(inner)

    created = nonce = keyid = alg = None
    for part in rest[close + 1 :].split(";"):
        if not part:
            continue
        key, _eq, raw = part.partition("=")
        if not _eq:
            return None
        if key == "created":
            try:
                created = int(raw)
            except ValueError:
                return None
        elif key in ("nonce", "keyid", "alg"):
            if len(raw) < 2 or not raw.startswith('"') or not raw.endswith('"'):
                return None
            value = raw[1:-1]
            if key == "nonce":
                nonce = value
            elif key == "keyid":
                keyid = value
            else:
                alg = value
        else:
            # An unknown parameter is refused, not skipped.
            return None

    if created is None:
        return None
    return PresentedSignatureInput(
        label=label.strip(),
        components=tuple(components),
        params=SignatureParams(created=created, nonce=nonce, keyid=keyid, alg=alg),
    )


def parse_signature(field_value: str, expect_label: str) -> bytes | None:
    """Decode a single-signature ``Signature`` value (``label=:base64:``).

    Returns ``None`` unless it carries ``expect_label``.
    """
    text = field_value.strip()
    label, _eq, rest = text.partition("=")
    if not _eq or label.strip() != expect_label:
        return None
    rest = rest.strip()
    if len(rest) < 2 or not rest.startswith(":") or not rest.endswith(":"):
        return None
    try:
        return base64.b64decode(rest[1:-1], validate=True)
    except Exception:
        return None


def build_request_context(
    method: str,
    authority: str,
    path: str,
    body: bytes,
    vaid_b64: str,
    tenant_id: str,
    query: str | None = None,
    extra_headers: Iterable[tuple[str, str]] = (),
) -> RequestContext:
    """A :class:`RequestContext` carrying the three SYNTHERA covered headers.

    ``content-digest`` is computed here rather than taken from the caller, so a
    signer cannot sign a digest that does not describe the body it is sending.
    """
    ctx = RequestContext(method=method, authority=authority, path=path, query=query)
    ctx.with_header(HEADER_CONTENT_DIGEST, content_digest_sha256(body))
    ctx.with_header("x-synthera-vaid", vaid_b64)
    ctx.with_header("x-synthera-tenant", tenant_id)
    for name, value in extra_headers:
        ctx.with_header(name, value)
    return ctx
