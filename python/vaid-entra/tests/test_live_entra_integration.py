"""Opt-in integration test: drives entra-proof/run.sh against a real
Microsoft Entra ID tenant.

Skipped unless VAID_LIVE_ENTRA=1 is set, and does not run in the default
test suite or in CI - it needs Docker, a real Entra tenant, and the env
vars entra-proof/SETUP.md names. See entra-proof/README.md for what it
proves and why it is not a byte-identity vector the way the package's own
conformance check is.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("VAID_LIVE_ENTRA") != "1",
    reason="live Entra integration test: set VAID_LIVE_ENTRA=1 to run (requires Docker + a real Entra tenant - see entra-proof/SETUP.md)",
)

ENTRA_PROOF_DIR = Path(__file__).resolve().parent.parent / "entra-proof"


def test_live_entra_proof():
    result = subprocess.run(
        [str(ENTRA_PROOF_DIR / "run.sh")],
        cwd=ENTRA_PROOF_DIR,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, (
        f"entra-proof/run.sh exited {result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert "LIVE ENTRA PROOF: PASS" in result.stdout
