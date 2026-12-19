from __future__ import annotations

import pytest

from helpers import DEFAULT_CLIENT_ID, DEFAULT_TENANT_ID, make_entra_tenant


@pytest.fixture
def tenant_id() -> str:
    return DEFAULT_TENANT_ID


@pytest.fixture
def client_id() -> str:
    return DEFAULT_CLIENT_ID


@pytest.fixture
def entra_tenant(tenant_id):
    return make_entra_tenant(tenant_id=tenant_id)
