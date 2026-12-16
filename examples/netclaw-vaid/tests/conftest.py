import sys
from pathlib import Path

import pytest

EXAMPLE_ROOT = Path(__file__).resolve().parent.parent
if str(EXAMPLE_ROOT) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_ROOT))

from netclaw_checkout import NetClawUnavailable, load_protected_contract  # noqa: E402


@pytest.fixture(scope="session")
def netclaw_contract():
    """The real, pinned NetClaw ``protected_contract`` module. Skips the whole
    session's NetClaw-dependent tests (rather than failing them) if the pinned
    checkout cannot be fetched — e.g. no network in an offline dev sandbox.
    CI always has network to a public GitHub repository, so this should never
    skip there."""
    try:
        return load_protected_contract()
    except NetClawUnavailable as exc:
        pytest.skip(f"pinned NetClaw checkout unavailable: {exc}")
