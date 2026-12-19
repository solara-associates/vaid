"""The Entra "door": verify a presented Microsoft Entra ID OIDC ID token and
extract the identity it asserts.

This module answers exactly one question - is the presented ID token a
currently-valid, correctly-signed token issued by the configured Entra
tenant for the configured audience - and nothing else. It does not touch
keys, PoP, or the VAID mint; :mod:`vaid_entra.mint` composes this with those,
the same split :mod:`vaid_spiffe.svid` / :mod:`vaid_spiffe.mint` makes for
SPIFFE.

Every check fails closed: any defect (expired token, wrong issuer, wrong
audience, bad signature, no ``tid`` claim) raises
:class:`vaid_mint.error.IdentityError` and no :class:`VerifiedEntraIdentity`
is returned.

**Single-tenant only, by design, not yet.** This module validates against
exactly one ``expected_issuer`` the caller configures
(``https://login.microsoftonline.com/{tenant-id}/v2.0``) - there is no
``common``/``organizations`` multi-tenant mode. Accepting a multi-tenant
issuer safely requires an explicit tenant allow-list (otherwise any Entra
tenant on earth can mint a root VAID through this door), which is a real
design decision nobody has made yet (DESIGN-s1026.md S3, "needs Allan").
Single-tenant is the safe default and the one the design doc already
settled without a decision being required; widening it is a follow-up, not
a silent default.

**The JWKS is caller-supplied, never fetched by this module.** Exactly the
same posture :mod:`vaid_spiffe.svid` takes with its ``trust_bundle``: the
discovery document and JWKS for the configured tenant are fetched and
cached out of band (``https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys``),
by whatever HTTP client and caching policy the deployment already uses for
such things. This keeps the verification path here synchronous, dependency-light,
and trivially testable without network access or a live Entra tenant.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

import jwt
from jwt import PyJWKSet
from jwt.exceptions import InvalidTokenError

from vaid_mint.error import IdentityError

__all__ = ["VerifiedEntraIdentity", "verify_entra_token"]

#: Entra ID tokens are RS256-signed; this is the only algorithm this door
#: accepts, named explicitly rather than inferred from the token's own
#: header `alg` (never trust the untrusted input to say which algorithm
#: verifies it - the classic "alg: none" / HMAC-confusion family of bugs
#: starts exactly there).
ENTRA_ID_TOKEN_ALG = "RS256"

#: Allowed clock skew between this verifier and Entra, for exp/nbf/iat.
#: Mirrors the freshness windows used elsewhere in this estate
#: (vaid_mint.MINT_POP_FRESHNESS_SECS, vaid_spiffe's possession window).
CLOCK_SKEW_LEEWAY_SECS = 300


@dataclass(frozen=True)
class VerifiedEntraIdentity:
    """The result of a successful :func:`verify_entra_token`: the Entra
    identity reference the token asserts, bound by reference (never inside
    the signed VAID document - see docs/SPEC-GAP.md)."""

    #: Entra tenant ID (`tid` claim) - the tenant that issued the token.
    tenant_id: str
    #: Entra object ID (`oid` claim) of the subject the token was issued
    #: for - a user or a service principal, depending on the flow.
    oid: str
    #: Entra application ID (`appid`/`azp` claim) of the client the token
    #: was issued to, when present. Absent for some token shapes (e.g. a
    #: v2.0 token issued via an authorization-code flow to a SPA may carry
    #: `azp` instead of `appid`); never required to be present.
    appid: str | None
    #: The issuer this token actually carried, exactly as presented -
    #: recorded alongside the parsed identity so an audit record can show
    #: precisely which tenant's issuer URL was checked, not just the bare
    #: `tid`.
    issuer: str


def verify_entra_token(
    id_token: str,
    *,
    jwks: dict,
    expected_issuer: str,
    expected_audience: str,
    expected_tenant_id: str,
    time: datetime | None = None,
) -> VerifiedEntraIdentity:
    """Verify a presented Entra OIDC ID token against a supplied JWKS.

    Args:
        id_token: The compact-serialized Entra ID token (JWS).
        jwks: The Entra tenant's JSON Web Key Set, as a dict - fetched out
            of band from the tenant's OIDC discovery document
            (``https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys``).
            There is no HTTP client in this module; the caller supplies this,
            exactly as a SPIFFE verifier is supplied its trust bundle.
        expected_issuer: The single issuer this deployment trusts -
            ``https://login.microsoftonline.com/{tenant-id}/v2.0`` for the
            configured tenant. The token's own `iss` claim must match this
            exactly; there is no multi-tenant (`common`/`organizations`) mode.
        expected_audience: The configured client/application ID (or App ID
            URI) this deployment's App Registration expects as `aud`.
        expected_tenant_id: The tenant ID this deployment binds VAID mints
            to - checked against the token's own `tid` claim. Not derived
            from `expected_issuer` (a defect in that URL should not silently
            propagate into the tenant check); both must independently agree.
        time: The instant to validate `exp`/`nbf`/`iat` against. Defaults to
            now (UTC). A test fixes this for deterministic vectors.

    Returns:
        The verified identity reference.

    Raises:
        vaid_mint.error.IdentityError: on any failure - a token that is not
            a well-formed JWS, a `kid` not present in `jwks`, a bad
            signature, a wrong issuer, a wrong audience, an expired or
            not-yet-valid token, or a missing/mismatched `tid` claim. Fails
            closed: a defect anywhere means no :class:`VerifiedEntraIdentity`.
    """
    try:
        key_set = PyJWKSet.from_dict(jwks)
    except (InvalidTokenError, KeyError, TypeError, ValueError) as exc:
        raise IdentityError(f"Entra JWKS is not well-formed: {exc}") from exc

    try:
        header = jwt.get_unverified_header(id_token)
    except InvalidTokenError as exc:
        raise IdentityError(f"Entra ID token is not a well-formed JWS: {exc}") from exc

    kid = header.get("kid")
    signing_key = None
    for candidate in key_set.keys:
        if candidate.key_id == kid:
            signing_key = candidate
            break
    if signing_key is None:
        raise IdentityError(
            f"Entra ID token's kid {kid!r} is not present in the supplied JWKS - "
            "cannot verify its signature"
        )

    verify_time = time or datetime.now(timezone.utc)
    try:
        claims = jwt.decode(
            id_token,
            key=signing_key,
            algorithms=[ENTRA_ID_TOKEN_ALG],
            audience=expected_audience,
            issuer=expected_issuer,
            leeway=CLOCK_SKEW_LEEWAY_SECS,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except InvalidTokenError as exc:
        raise IdentityError(f"Entra ID token did not verify: {exc}") from exc

    # jwt.decode validates exp/nbf relative to the real wall clock; re-derive
    # the same pass/fail against the caller-supplied `time` so a test can
    # drive a deterministic instant, mirroring vaid_spiffe.svid's `time`
    # parameter rather than inventing a second meaning for it.
    now_ts = verify_time.timestamp()
    exp = claims.get("exp")
    if exp is not None and now_ts > exp + CLOCK_SKEW_LEEWAY_SECS:
        raise IdentityError("Entra ID token has expired")
    nbf = claims.get("nbf")
    if nbf is not None and now_ts < nbf - CLOCK_SKEW_LEEWAY_SECS:
        raise IdentityError("Entra ID token is not yet valid (nbf)")

    tid = claims.get("tid")
    if not isinstance(tid, str) or not tid:
        raise IdentityError("Entra ID token carries no `tid` (tenant) claim")
    if tid != expected_tenant_id:
        raise IdentityError(
            f"Entra ID token tenant '{tid}' does not match the expected "
            f"tenant '{expected_tenant_id}'"
        )

    oid = claims.get("oid")
    if not isinstance(oid, str) or not oid:
        raise IdentityError("Entra ID token carries no `oid` (subject) claim")

    appid = claims.get("appid") or claims.get("azp")
    if appid is not None and not isinstance(appid, str):
        appid = None

    return VerifiedEntraIdentity(
        tenant_id=tid,
        oid=oid,
        appid=appid,
        issuer=claims["iss"],
    )
