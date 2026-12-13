"""Outbound direction: exchange a verified VAID chain for a real Entra
access token, via Microsoft Entra Workload Identity Federation (WIF).

This is a thin wrapper over :func:`vaid_jwt_bridge.exchange.exchange` - the
full VAID chain verify (signature, attenuation, revocation, trust-domain
binding) runs there, UNMODIFIED. This module adds exactly one thing the
bridge cannot do on its own: POST the bridge's own short-lived JWT to
Entra's token endpoint as a ``client_assertion``, under the standard OAuth2
client-credentials flow, and return the resulting *Entra* access token
instead of the bridge's own JWT.

**What this is NOT.** "Exchange a VAID for an Entra token" cannot mean
"self-sign a JWT and have Entra accept it" - Entra validates tokens against
its own issuer and JWKS, not an arbitrary bridge's. Workload Identity
Federation is the standard Microsoft mechanism for the gap: an Entra admin
configures a federated identity credential on an App Registration, naming
this deployment's own ``issuer``/JWKS as a trusted external OIDC issuer.
Entra then accepts the bridge's JWT as a ``client_assertion`` and returns a
genuine Entra access token in exchange - see DESIGN-s1026.md S1b/S2.

**The one-time Entra-side configuration is not this module's job.** An
Entra admin (Allan's test tenant for Solara-side proving, the buyer's
tenant for a real pilot) must create the App Registration and its federated
identity credential, naming this deployment's ``issuer`` URL and the
``subject`` to check the bridge JWT's ``sub`` against, before any call here
can succeed. This is an IAM-shaped action in an Entra tenant - out of scope
for any package to do unprompted, same spirit as this estate's "no IAM
commands" rule even though Entra is not GCP.

**WIF yields an application token, never a user-context token.** The
OAuth2 client-credentials flow this module drives authenticates the *app*
(the App Registration), not any specific Entra user. The returned access
token is scoped to whatever that App Registration is authorized for - it
does not carry a specific human's Entra identity/claims. A target that
needs a user-context token (on-behalf-of a real Entra user) needs a
materially different, harder flow that Entra itself must vouch for - out
of scope here until a buyer's actual requirement is known (DESIGN-s1026.md
S1b, "what WIF does NOT give you").
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from vaid_jwt_bridge import Denied, ExchangeRequest, Issued, exchange
from vaid_jwt_bridge.keys import Signer
from vaid_jwt_bridge.trust import TrustedIssuers
from vaid_mint.revocation import RevocationCheck

#: RFC 7523 / OAuth2 client-assertion type for a JWT-bearer client
#: credential - the exact string Entra's token endpoint requires in
#: ``client_assertion_type`` for a WIF exchange.
CLIENT_ASSERTION_TYPE_JWT_BEARER = (
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

#: OAuth2 ``grant_type`` for the client-credentials flow WIF uses - this is
#: an application-context exchange, never a user-context one (module
#: docstring, "WIF yields an application token").
GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials"


@runtime_checkable
class TokenEndpointClient(Protocol):
    """What :func:`exchange_for_entra` needs to reach Entra's token
    endpoint. Deliberately minimal and injectable - a test supplies a fake
    that returns a canned response with no network access; the default
    (:class:`UrllibTokenEndpointClient`) uses only the standard library, so
    this package adds no new HTTP dependency for a single POST."""

    def post(self, token_endpoint: str, form: dict) -> "_RawTokenResponse":
        ...


@dataclass(frozen=True)
class _RawTokenResponse:
    """The token endpoint's raw HTTP response - status code and parsed JSON
    body - before this module interprets it as :class:`WifIssued` or
    :class:`WifError`."""

    status_code: int
    body: dict


class UrllibTokenEndpointClient:
    """The default :class:`TokenEndpointClient`: a single
    ``application/x-www-form-urlencoded`` POST via the standard library.
    No new dependency for one HTTP call."""

    def __init__(self, *, timeout_seconds: float = 10.0) -> None:
        self._timeout_seconds = timeout_seconds

    def post(self, token_endpoint: str, form: dict) -> _RawTokenResponse:
        data = urllib.parse.urlencode(form).encode("utf-8")
        request = urllib.request.Request(
            token_endpoint,
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout_seconds) as response:
                body = json.loads(response.read().decode("utf-8"))
                return _RawTokenResponse(status_code=response.status, body=body)
        except urllib.error.HTTPError as exc:
            body_bytes = exc.read()
            try:
                body = json.loads(body_bytes.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                body = {"error": "unknown_error", "error_description": body_bytes.decode("utf-8", "replace")}
            return _RawTokenResponse(status_code=exc.code, body=body)


@dataclass(frozen=True)
class WifIssued:
    """A successful WIF exchange: a genuine Entra access token.

    **Application-context, not user-context** (module docstring) - this
    token asserts "this authorized app", never a specific Entra user.
    """

    access_token: str
    token_type: str
    expires_in: int


@dataclass(frozen=True)
class WifError:
    """Entra's token endpoint refused the client-assertion exchange -
    distinct from :class:`vaid_jwt_bridge.Denied`, which is the VAID chain
    verify refusing *before* anything was ever sent to Entra. A caller can
    tell the two apart: a :class:`~vaid_jwt_bridge.Denied` means the VAID
    chain itself did not verify; a :class:`WifError` means the chain
    verified and the bridge issued its own JWT, but Entra did not accept it
    as a client assertion (misconfigured federated credential, wrong
    audience/subject, etc.)."""

    error: str
    error_description: str


EntraExchangeResult = WifIssued | WifError | Denied


def exchange_for_entra(
    request: ExchangeRequest,
    *,
    keys: TrustedIssuers,
    revocation: RevocationCheck,
    bridge_issuer: str,
    bridge_signer: Signer,
    entra_tenant_id: str,
    entra_client_id: str,
    scope: str,
    token_client: TokenEndpointClient | None = None,
) -> EntraExchangeResult:
    """Verify ``request``'s VAID chain end to end and, only on a full pass,
    exchange the resulting bridge JWT for a genuine Entra access token via
    Workload Identity Federation.

    Args:
        request: The VAID chain presentation - identical shape to
            :func:`vaid_jwt_bridge.exchange.exchange`'s own request.
            ``request.audience`` is the bridge's own audience claim (its
            `aud`, not Entra's) - typically this deployment's own
            `entra_client_id`, since that is what the federated credential's
            `subject`/`audience` will be configured to expect, but this
            module does not assume that: the caller sets it explicitly.
        keys: The bridge's trust anchor - unchanged from
            :func:`vaid_jwt_bridge.exchange.exchange`.
        revocation: The bridge's revocation check - unchanged.
        bridge_issuer: This deployment's own ``https://`` issuer URL - the
            one the Entra federated identity credential names as its
            trusted external OIDC issuer.
        bridge_signer: The bridge's own signing key - unchanged.
        entra_tenant_id: The Entra tenant whose token endpoint this call
            targets.
        entra_client_id: The App Registration's client (application) ID -
            sent as Entra's `client_id` form field.
        scope: The Entra scope being requested (e.g.
            ``"api://target-app/.default"``) - required by Entra's
            client-credentials flow; this module does not default it,
            since the wrong default would silently request the wrong
            resource.
        token_client: Who actually POSTs to Entra's token endpoint.
            Defaults to :class:`UrllibTokenEndpointClient`. Inject a fake
            for a test that must not make a real network call.

    Returns:
        - :class:`~vaid_jwt_bridge.Denied`, unchanged, if the VAID chain
          itself did not verify - nothing is ever sent to Entra (module
          docstring: "On Denied ... the adapter returns the bridge's denial
          reason unchanged").
        - :class:`WifError` if the chain verified, the bridge issued its own
          JWT, but Entra's token endpoint refused the client-assertion
          exchange.
        - :class:`WifIssued` with a genuine Entra access token on a full
          pass.
    """
    bridge_result = exchange(
        request,
        keys=keys,
        revocation=revocation,
        issuer=bridge_issuer,
        signer=bridge_signer,
    )
    if isinstance(bridge_result, Denied):
        return bridge_result

    assert isinstance(bridge_result, Issued)  # exhaustive: ExchangeResult = Issued | Denied

    client = token_client or UrllibTokenEndpointClient()
    token_endpoint = (
        f"https://login.microsoftonline.com/{entra_tenant_id}/oauth2/v2.0/token"
    )
    form = {
        "grant_type": GRANT_TYPE_CLIENT_CREDENTIALS,
        "client_id": entra_client_id,
        "client_assertion_type": CLIENT_ASSERTION_TYPE_JWT_BEARER,
        "client_assertion": bridge_result.access_token,
        "scope": scope,
    }
    raw = client.post(token_endpoint, form)

    if raw.status_code != 200 or "access_token" not in raw.body:
        return WifError(
            error=str(raw.body.get("error", "unknown_error")),
            error_description=str(
                raw.body.get("error_description", f"Entra token endpoint returned HTTP {raw.status_code}")
            ),
        )

    return WifIssued(
        access_token=raw.body["access_token"],
        token_type=str(raw.body.get("token_type", "Bearer")),
        expires_in=int(raw.body.get("expires_in", 0)),
    )
