"""Unit tests for the Entra OIDC door itself (:mod:`vaid_entra.entra_token`),
independent of minting - signature, issuer, audience, tenant, and expiry,
each refused on its own."""

from __future__ import annotations

import datetime

import pytest
from vaid_mint.error import IdentityError

from vaid_entra.entra_token import verify_entra_token

from helpers import make_entra_tenant, make_id_token


def test_valid_token_verifies(entra_tenant, client_id):
    token = make_id_token(entra_tenant, client_id=client_id, oid="user-oid-1")
    identity = verify_entra_token(
        token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )
    assert identity.tenant_id == entra_tenant["tenant_id"]
    assert identity.oid == "user-oid-1"
    assert identity.issuer == entra_tenant["issuer"]


def test_wrong_signing_key_is_refused(entra_tenant, client_id, tenant_id):
    other_tenant = make_entra_tenant(tenant_id=tenant_id, kid=entra_tenant["kid"])
    # Same tenant id and kid, but a DIFFERENT private key - a token signed by
    # it must not verify against the original tenant's JWKS.
    token = make_id_token(other_tenant, client_id=client_id)
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=tenant_id,
        )


def test_wrong_audience_is_refused(entra_tenant, client_id):
    token = make_id_token(entra_tenant, client_id=client_id, audience="some-other-client")
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_wrong_issuer_is_refused(entra_tenant, client_id):
    token = make_id_token(
        entra_tenant,
        client_id=client_id,
        issuer="https://login.microsoftonline.com/some-other-tenant/v2.0",
    )
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_wrong_tid_claim_is_refused(entra_tenant, client_id):
    token = make_id_token(entra_tenant, client_id=client_id, tid="a-different-tenant-id")
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_missing_tid_claim_is_refused(entra_tenant, client_id):
    token = make_id_token(entra_tenant, client_id=client_id, omit_tid=True)
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_missing_oid_claim_is_refused(entra_tenant, client_id):
    token = make_id_token(entra_tenant, client_id=client_id, omit_oid=True)
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_expired_token_is_refused(entra_tenant, client_id):
    token = make_id_token(
        entra_tenant,
        client_id=client_id,
        now=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2),
        exp_delta=datetime.timedelta(hours=1),
    )
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_not_yet_valid_token_is_refused(entra_tenant, client_id):
    token = make_id_token(
        entra_tenant,
        client_id=client_id,
        now=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1),
        nbf_delta=datetime.timedelta(minutes=0),
    )
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_unknown_kid_is_refused(entra_tenant, client_id):
    other_tenant_same_claims = make_entra_tenant(tenant_id=entra_tenant["tenant_id"], kid="a-different-kid")
    token = make_id_token(other_tenant_same_claims, client_id=client_id)
    with pytest.raises(IdentityError):
        verify_entra_token(
            token,
            jwks=entra_tenant["jwks"],  # does not contain the signing kid
            expected_issuer=entra_tenant["issuer"],
            expected_audience=client_id,
            expected_tenant_id=entra_tenant["tenant_id"],
        )


def test_appid_optional(entra_tenant, client_id):
    token = make_id_token(entra_tenant, client_id=client_id, appid=None)
    identity = verify_entra_token(
        token,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )
    assert identity.appid is None

    token_with_appid = make_id_token(entra_tenant, client_id=client_id, appid=client_id)
    identity2 = verify_entra_token(
        token_with_appid,
        jwks=entra_tenant["jwks"],
        expected_issuer=entra_tenant["issuer"],
        expected_audience=client_id,
        expected_tenant_id=entra_tenant["tenant_id"],
    )
    assert identity2.appid == client_id
