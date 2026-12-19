"""Minimal draft-carleton-workload-authz-grant-02 (WAG) flow: just enough for
an agent to authenticate as a workload and for a relying party to recover its
``(iss, sub)`` identity, audited field-by-field against the draft.

**Stubbed, not a production Authorization Server.** What is real: the WAG
JWT itself — ``typ: oauth-wag+jwt``, ES256-signed, the exact REQUIRED claims
(``iss``/``sub``/``aud``/``exp``/``iat``/``jti``) and the OPTIONAL ``scope``/
``nickname`` — and the AS-side verification the draft specifies (resolve the
WIP registration by ``iss``, verify against ITS keys, check the standard JWT
claims). What is stubbed: there is no HTTP token endpoint, no
``grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`` wire exchange, and
no issued OAuth access token — this harness's worked example only needs the
AS to recover a verified ``AgentRecord`` from the assertion, which is the
input the delegation composition in ``compose.py`` actually consumes. A real
AS would additionally mint and return an access token per its own policy;
that step is orthogonal to the VAID composition this example demonstrates
and is not built.
"""

from __future__ import annotations

import datetime
import uuid
from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

WAG_TYP = "oauth-wag+jwt"
WAG_ALG = "ES256"


@dataclass(frozen=True)
class AgentRecord:
    """What the AS recovers from a verified WAG assertion — the ``(iss, sub)``
    pair the draft requires an AS to key its records on (never ``sub`` alone),
    plus the optional claims it asserts."""

    iss: str
    sub: str
    scope: str | None
    nickname: str | None


class WorkloadIdentityProvider:
    """A WIP: one issuer identifier, one signing key. Issues WAG assertions
    for agents it has created (stage 2 of the draft's flow is the platform's
    own business and is not modelled — this class only does stage-3 issuance)."""

    def __init__(self, issuer: str, *, key_id: str = "wip-key-1") -> None:
        self.issuer = issuer
        self.key_id = key_id
        self._private_key = ec.generate_private_key(ec.SECP256R1())

    def public_key(self):
        return self._private_key.public_key()

    def issue_wag(
        self,
        *,
        agent_sub: str,
        audience: str,
        scope: str | None = None,
        nickname: str | None = None,
        now: datetime.datetime | None = None,
        ttl_seconds: int = 300,
    ) -> str:
        now = now or datetime.datetime.now(datetime.timezone.utc)
        claims: dict = {
            "iss": self.issuer,
            "sub": agent_sub,
            "aud": audience,
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(seconds=ttl_seconds)).timestamp()),
            "jti": uuid.uuid4().hex,
        }
        if scope is not None:
            claims["scope"] = scope
        if nickname is not None:
            claims["nickname"] = nickname
        return jwt.encode(
            claims,
            self._private_key,
            algorithm=WAG_ALG,
            headers={"typ": WAG_TYP, "kid": self.key_id},
        )


class WipRegistry:
    """The AS-side half of stage 1: a mapping of registered WIPs by issuer
    identifier, matched by simple string comparison of ``iss`` exactly as the
    draft specifies (§3 of AUDIT-WAG.md)."""

    def __init__(self) -> None:
        self._by_issuer: dict[str, WorkloadIdentityProvider] = {}

    def register(self, wip: WorkloadIdentityProvider) -> None:
        self._by_issuer[wip.issuer] = wip

    def resolve(self, issuer: str) -> WorkloadIdentityProvider | None:
        return self._by_issuer.get(issuer)


class WagVerificationError(Exception):
    """A WAG assertion was refused. Carries no partial record — the draft's
    verification is a gate, not a grading."""


def verify_wag(registry: WipRegistry, assertion: str, *, audience: str) -> AgentRecord:
    """Verify a WAG assertion per the draft's stage-3 AS checks: resolve the
    WIP by the UNVERIFIED ``iss`` first (needed to find the key), then verify
    signature/``typ``/``aud``/``exp``/``iat`` against that WIP's own key — so a
    forged ``iss`` can only ever point at that WIP's own public key, never an
    attacker-chosen one. Fails closed: any failure raises
    :class:`WagVerificationError`, never returns a partial record."""
    try:
        unverified = jwt.decode(assertion, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise WagVerificationError(f"unparseable WAG assertion: {exc}") from exc

    issuer = unverified.get("iss")
    if not isinstance(issuer, str):
        raise WagVerificationError("WAG assertion missing string 'iss'")
    wip = registry.resolve(issuer)
    if wip is None:
        raise WagVerificationError(f"no Workload Identity Provider registered for iss={issuer!r}")

    header = jwt.get_unverified_header(assertion)
    if header.get("typ") != WAG_TYP:
        raise WagVerificationError(f"unexpected typ {header.get('typ')!r}, want {WAG_TYP!r}")

    try:
        claims = jwt.decode(
            assertion,
            wip.public_key(),
            algorithms=[WAG_ALG],
            audience=audience,
            issuer=issuer,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise WagVerificationError(f"WAG assertion failed verification: {exc}") from exc

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise WagVerificationError("WAG assertion has no usable 'sub'")

    return AgentRecord(
        iss=issuer,
        sub=sub,
        scope=claims.get("scope"),
        nickname=claims.get("nickname"),
    )
