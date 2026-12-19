"""Prove vaid_entra against a REAL Microsoft Entra ID tenant, not the
in-process throwaway RSA "tenant" vaid_entra.conformance generates.

Two independent legs, because their setup cost is very different (see
README.md):

  INBOUND  (default, runs whenever ENTRA_TENANT_ID/ENTRA_CLIENT_ID and
            either ENTRA_ID_TOKEN or ENTRA_CLIENT_SECRET are set): a real
            Entra-issued token, verified against the tenant's real, live
            JWKS, mints a VAID through vaid_entra.mint.EntraMint - the
            unmodified package function, exactly as examples/quickstart.py
            calls it, just with real bytes instead of a synthetic token.

  OUTBOUND (opt-in: only when BRIDGE_ISSUER_URL and BRIDGE_SIGNING_KEY_PEM
            are set): a verified VAID chain is exchanged for a real Entra
            access token via vaid_entra.exchange.exchange_for_entra, which
            wraps vaid_jwt_bridge.exchange() unmodified. This leg needs a
            PUBLICLY reachable bridge issuer (see README.md "What outbound
            needs") - when one is not configured, this leg is skipped with
            an explicit message, never faked.

Also supports `--mint-fixed-identity`: mints and persists the ONE root VAID
the outbound leg presents every run (see README.md "Why a fixed identity").
Run once per Entra federated-credential registration, not on every proof run.

Exit code 0 means every check that ran passed against the live tenant. A
skipped leg does not fail the run; it is reported as skipped.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vaid_mint import InMemoryAudit, MintService, ReferenceIssuer, VaidSeed, prefix_entry
from vaid_mint.error import IdentityError
from vaid_mint.revocation import InMemoryRevocationList

from vaid_entra.mint import EntraMint, EntraPresentation
from vaid_entra.exchange import WifError, WifIssued, exchange_for_entra
from vaid_jwt_bridge import Denied, ExchangeRequest
from vaid_jwt_bridge.keys import load_signer_from_env
from vaid_jwt_bridge.trust import TrustedIssuers

FIXED_IDENTITY_PATH = Path(__file__).resolve().parent / "fixed-proof-identity.json"

#: Fixed proof identity's root-VAID TTL. Long enough to outlive the gap
#: between `--mint-fixed-identity` and whenever Allan actually runs the
#: outbound leg against Entra; re-run the mint step if it expires.
FIXED_IDENTITY_TTL_HOURS = 24 * 180


class LiveProofError(Exception):
    pass


# ----------------------------------------------------------------------
# Inbound: real Entra ID token -> EntraMint
# ----------------------------------------------------------------------


def _fetch_jwks(tenant_id: str) -> dict:
    """GET the tenant's real OIDC discovery JWKS - a public, unauthenticated
    endpoint. No HTTP client dependency: vaid_entra makes no network call of
    its own (module docstring, vaid_entra.entra_token); this harness is the
    caller that supplies it, exactly as a real deployment would."""
    url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise LiveProofError(f"could not fetch JWKS from {url}: {exc}") from exc


def _fetch_id_token_via_client_credentials(
    *, tenant_id: str, client_id: str, client_secret: str, scope: str
) -> str:
    """Acquire a real Entra-issued token via the OAuth2 client-credentials
    grant, for the app's own exposed API (`scope`, typically
    `api://{client_id}/.default` - see SETUP.md "Expose an API"). This is an
    app-only access token, not a user-context ID token; its claim shape
    (iss/aud/exp/tid/oid/appid) is exactly what vaid_entra.entra_token
    validates - see README.md "Which Entra token this proves against"."""
    token_endpoint = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    form = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": scope,
    }
    data = urllib.parse.urlencode(form).encode("utf-8")
    request = urllib.request.Request(
        token_endpoint,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise LiveProofError(
            f"Entra token endpoint refused the client-credentials request: "
            f"HTTP {exc.code}: {detail}"
        ) from exc
    token = body.get("access_token")
    if not token:
        raise LiveProofError(f"Entra token endpoint response carried no access_token: {body}")
    return token


def _build_pop(seed: VaidSeed, operating_key: Ed25519PrivateKey, operating_pub: bytes):
    from vaid_mint import build_mint_pop_payload
    from vaid_mint.mint_types import MintPop
    from vaid_pop import canonical_request_signing_bytes, utc_whole_second_rfc3339

    nonce = uuid.uuid4().hex
    issued_at = utc_whole_second_rfc3339()
    payload = build_mint_pop_payload(seed, public_key_der=operating_pub, nonce=nonce, issued_at=issued_at)
    digest = canonical_request_signing_bytes(payload)
    return MintPop(nonce=nonce, issued_at=issued_at, signature=operating_key.sign(digest))


def _entra_mint_and_verify(
    id_token: str, *, jwks: dict, expected_issuer: str, expected_audience: str, expected_tenant_id: str
):
    """Mint over `id_token` and return the EntraMintResult. Raises
    LiveProofError if the result does not verify."""
    operating_key = Ed25519PrivateKey.generate()
    operating_pub = operating_key.public_key().public_bytes_raw()
    seed = VaidSeed(
        agent_class="runner",
        version="1.0.0",
        tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")],
        capability_set=["read"],
        public_key_der=operating_pub,
    )
    pop = _build_pop(seed, operating_key, operating_pub)

    audit = InMemoryAudit()
    issuer = ReferenceIssuer.ephemeral(1, "vaid.example").assuming_nothing_revoked()
    mint = EntraMint(MintService(issuer, audit), audit)
    presentation = EntraPresentation(
        id_token=id_token,
        jwks=jwks,
        expected_issuer=expected_issuer,
        expected_audience=expected_audience,
        expected_tenant_id=expected_tenant_id,
    )
    result = mint.mint_root_with_entra_token(seed, presentation, pop)
    if not issuer.verify_vaid(result.vaid):
        raise LiveProofError("a VAID minted over a real Entra ID token did not verify")
    return result


def run_inbound_checks() -> list[str]:
    tenant_id = os.environ["ENTRA_TENANT_ID"]
    client_id = os.environ["ENTRA_CLIENT_ID"]
    id_token = os.environ.get("ENTRA_ID_TOKEN")
    if not id_token:
        client_secret = os.environ["ENTRA_CLIENT_SECRET"]
        scope = os.environ.get("ENTRA_TOKEN_SCOPE", f"api://{client_id}/.default")
        id_token = _fetch_id_token_via_client_credentials(
            tenant_id=tenant_id, client_id=client_id, client_secret=client_secret, scope=scope
        )

    jwks = _fetch_jwks(tenant_id)
    expected_issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"

    passed: list[str] = []

    # (1) Real token, correct tenant: mints and verifies.
    result = _entra_mint_and_verify(
        id_token,
        jwks=jwks,
        expected_issuer=expected_issuer,
        expected_audience=client_id,
        expected_tenant_id=tenant_id,
    )
    if result.entra_tenant_id != tenant_id:
        raise LiveProofError(
            f"minted VAID bound tenant {result.entra_tenant_id!r}, expected {tenant_id!r}"
        )
    print(f"real Entra token verified: tenant={result.entra_tenant_id} oid={result.entra_oid} appid={result.entra_appid}")
    print(f"minted VAID: {result.vaid['vaid_id']}")
    passed.append(
        f"a real Entra ID token ({tenant_id}) minted a VAID ({result.vaid['vaid_id']}) that "
        "verifies under vaid_mint and carries the correct tenant/oid, bound by reference"
    )

    # (2) Same real token, wrong expected_tenant_id: refused, nothing minted.
    audit2 = InMemoryAudit()
    mint2 = EntraMint(MintService(ReferenceIssuer.ephemeral(1, "vaid.example").assuming_nothing_revoked(), audit2), audit2)
    operating_key2 = Ed25519PrivateKey.generate()
    operating_pub2 = operating_key2.public_key().public_bytes_raw()
    seed2 = VaidSeed(
        agent_class="runner", version="1.0.0", tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")], capability_set=["read"],
        public_key_der=operating_pub2,
    )
    pop2 = _build_pop(seed2, operating_key2, operating_pub2)
    presentation2 = EntraPresentation(
        id_token=id_token, jwks=jwks, expected_issuer=expected_issuer,
        expected_audience=client_id, expected_tenant_id="00000000-0000-0000-0000-000000000000",
    )
    try:
        mint2.mint_root_with_entra_token(seed2, presentation2, pop2)
    except IdentityError:
        pass
    else:
        raise LiveProofError("a real Entra token minted a VAID against a mismatched tenant")
    if not audit2.is_empty():
        raise LiveProofError("a refused real-token mint still wrote an audit record")
    passed.append("the same real Entra ID token, presented against the wrong expected_tenant_id, is refused")

    # (3) Same real token, verified against a deliberately past instant
    # (well beyond CLOCK_SKEW_LEEWAY_SECS): refused as expired.
    audit3 = InMemoryAudit()
    mint3 = EntraMint(MintService(ReferenceIssuer.ephemeral(1, "vaid.example").assuming_nothing_revoked(), audit3), audit3)
    operating_key3 = Ed25519PrivateKey.generate()
    operating_pub3 = operating_key3.public_key().public_bytes_raw()
    seed3 = VaidSeed(
        agent_class="runner", version="1.0.0", tenant_id="acme",
        scope_boundary=[prefix_entry("data.acme")], capability_set=["read"],
        public_key_der=operating_pub3,
    )
    pop3 = _build_pop(seed3, operating_key3, operating_pub3)
    presentation3 = EntraPresentation(
        id_token=id_token, jwks=jwks, expected_issuer=expected_issuer,
        expected_audience=client_id, expected_tenant_id=tenant_id,
    )
    far_future = datetime.now(timezone.utc) + timedelta(days=3650)
    try:
        mint3.mint_root_with_entra_token(seed3, presentation3, pop3, time=far_future)
    except IdentityError:
        pass
    else:
        raise LiveProofError("a real Entra token minted a VAID when checked long past its expiry")
    if not audit3.is_empty():
        raise LiveProofError("a refused expired-token mint still wrote an audit record")
    passed.append("the same real Entra ID token, checked long past its expiry, is refused (expiry is enforced)")

    return passed


# ----------------------------------------------------------------------
# Outbound: verified VAID chain -> real Entra access token via WIF
# ----------------------------------------------------------------------


def mint_fixed_identity() -> None:
    """One-time step: mint the ONE root VAID the outbound leg presents on
    every run, and persist it (plus its issuer's public kernel key) to
    FIXED_IDENTITY_PATH. See README.md "Why a fixed identity" - Entra
    federated-credential subjects are exact-string matches, so the outbound
    leg cannot mint a fresh (randomly-uuid4'd) root VAID every run; it must
    reuse the same one Allan registered."""
    trust_domain = "vaid-entra-proof.example"
    kernel_key = Ed25519PrivateKey.generate()
    issuer = ReferenceIssuer.from_seed(
        kernel_key.private_bytes_raw(), vaid_ttl_hours=FIXED_IDENTITY_TTL_HOURS, trust_domain=trust_domain
    )
    mint = MintService(issuer, InMemoryAudit())
    root = mint.mint_root(
        VaidSeed(
            agent_class="entra-proof",
            version="1.0.0",
            tenant_id="vaid-entra-proof",
            scope_boundary=[prefix_entry("entra-proof")],
            capability_set=["read"],
        )
    )
    FIXED_IDENTITY_PATH.write_text(
        json.dumps(
            {
                "trust_domain": trust_domain,
                "kernel_public_key_b64": issuer.kernel_public_key().hex(),
                "root_vaid": root,
            },
            indent=2,
        )
    )
    print(f"minted fixed proof identity: vaid_id={root['vaid_id']}")
    print(f"written to {FIXED_IDENTITY_PATH}")
    print()
    print(f"Register this EXACT value as the federated credential's Subject identifier: {root['vaid_id']}")


def run_outbound_check() -> list[str] | None:
    """Returns the passed checks, or None if this leg is not configured
    (not a failure - see module docstring)."""
    bridge_issuer = os.environ.get("BRIDGE_ISSUER_URL")
    if not bridge_issuer:
        print("outbound leg SKIPPED: BRIDGE_ISSUER_URL not set - no publicly reachable bridge "
              "issuer configured. See README.md \"What outbound needs\".")
        return None

    # Zero-size, not just missing: run.sh's docker bind mount pre-touches this
    # path on the host before a first run so Docker does not mount it as a
    # directory, which otherwise reads as "exists" even though nothing has
    # minted the fixed identity yet.
    if not FIXED_IDENTITY_PATH.exists() or FIXED_IDENTITY_PATH.stat().st_size == 0:
        raise LiveProofError(
            f"BRIDGE_ISSUER_URL is set but {FIXED_IDENTITY_PATH} does not exist - run "
            "`python live_entra_proof.py --mint-fixed-identity` once first, and register "
            "its printed vaid_id as the Entra federated credential's Subject."
        )
    identity = json.loads(FIXED_IDENTITY_PATH.read_text())

    entra_tenant_id = os.environ["ENTRA_TENANT_ID"]
    entra_client_id = os.environ["ENTRA_CLIENT_ID"]
    scope = os.environ.get("ENTRA_OUTBOUND_SCOPE", f"api://{entra_client_id}/.default")

    bridge_signer = load_signer_from_env("BRIDGE_SIGNING_KEY_PEM")
    keys = TrustedIssuers.from_raw_keys(
        [(identity["trust_domain"], bytes.fromhex(identity["kernel_public_key_b64"]))]
    )
    revocation = InMemoryRevocationList.assume_nothing_revoked()

    request = ExchangeRequest(leaf=identity["root_vaid"], chain=(), audience=entra_client_id)
    result = exchange_for_entra(
        request,
        keys=keys,
        revocation=revocation,
        bridge_issuer=bridge_issuer,
        bridge_signer=bridge_signer,
        entra_tenant_id=entra_tenant_id,
        entra_client_id=entra_client_id,
        scope=scope,
    )

    if isinstance(result, Denied):
        raise LiveProofError(f"the VAID chain itself was denied before Entra was ever contacted: {result.reason} - {result.detail}")
    if isinstance(result, WifError):
        raise LiveProofError(f"the bridge issued its own JWT, but Entra's token endpoint refused it: {result.error} - {result.error_description}")
    assert isinstance(result, WifIssued)

    print(f"real Entra access token issued via WIF: token_type={result.token_type} expires_in={result.expires_in}")
    return [
        f"a verified VAID chain (root {identity['root_vaid']['vaid_id']}) exchanged for a "
        f"genuine Entra access token via Workload Identity Federation"
    ]


# ----------------------------------------------------------------------


def main() -> int:
    if "--mint-fixed-identity" in sys.argv[1:]:
        mint_fixed_identity()
        return 0

    passed = run_inbound_checks()
    outbound_passed = run_outbound_check()
    if outbound_passed:
        passed += outbound_passed

    print(f"\nLIVE ENTRA PROOF: PASS - {len(passed)} check(s)")
    for p in passed:
        print(f" - {p}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except LiveProofError as exc:
        print(f"LIVE ENTRA PROOF: FAIL\n{exc}")
        sys.exit(1)
