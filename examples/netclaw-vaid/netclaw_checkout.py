"""Fetch the pinned NetClaw checkout and expose its real Border-assertion code.

NetClaw (github.com/automateyournetwork/netclaw, Apache-2.0) is not pip-installable
at the subdirectory this example needs: ``mcp-servers/protocol-mcp`` carries no
``pyproject.toml``/``setup.py``. So rather than reimplementing its signing format,
this module shallow-clones the real repository at one pinned commit and imports its
real code directly off disk. Nothing from NetClaw is vendored or redistributed here;
the clone is a build-time fetch of the upstream repository under its own Apache-2.0
license, same as a `cargo`/`pip`/`npm` dependency fetch.

Pinned commit: 8ea69773214946702dbad7c20e22e6641bd04abc (2026-12-15).

The only third-party dependency the imported modules need, transitively, is
``cryptography`` (already a vaid-mint dependency) — confirmed by reading
``bgp/federation/{protected_contract,named_delegation,ha/effect,ha/config,certs,
protected_runtime,resource_policy,sso_identity}.py`` at the pinned commit: every
import there is either stdlib or ``cryptography``. No ``fastmcp``/``scapy``/etc.
is required to produce or verify a real ``netclaw.named.assertion.v1`` envelope.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import ModuleType

NETCLAW_REPO = "https://github.com/automateyournetwork/netclaw.git"
NETCLAW_PINNED_SHA = "8ea69773214946702dbad7c20e22e6641bd04abc"

_CACHE_ROOT = Path(__file__).parent / ".netclaw-cache"


class NetClawUnavailable(RuntimeError):
    """Raised when the pinned NetClaw checkout could not be fetched or imported.

    Never raised for a refused assertion — that is NetClaw's own
    :class:`ProtectedError`. This is only "the dependency itself is not there",
    so a caller (a pytest fixture, ``run.py``) can skip/report cleanly instead of
    mistaking a missing clone for a security refusal.
    """


def _checkout_dir() -> Path:
    return _CACHE_ROOT / NETCLAW_PINNED_SHA


def ensure_checkout() -> Path:
    """Clone NetClaw into a local cache dir and pin it to the exact commit.

    Idempotent: returns the existing checkout if the pinned commit is already
    present. Network access is required only the first time (or in a fresh CI
    runner); nothing here contacts NetClaw at runtime afterwards.
    """
    target = _checkout_dir()
    marker = target / ".git"
    if marker.is_dir():
        head = subprocess.run(
            ["git", "-C", str(target), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30,
        )
        if head.returncode == 0 and head.stdout.strip() == NETCLAW_PINNED_SHA:
            return target
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["git", "clone", "--quiet", NETCLAW_REPO, str(target)],
            check=True, capture_output=True, text=True, timeout=180,
        )
        subprocess.run(
            ["git", "-C", str(target), "checkout", "--quiet", NETCLAW_PINNED_SHA],
            check=True, capture_output=True, text=True, timeout=30,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        raise NetClawUnavailable(
            f"could not fetch NetClaw @ {NETCLAW_PINNED_SHA} from {NETCLAW_REPO}: {exc}"
        ) from exc
    return target


def load_protected_contract() -> ModuleType:
    """Import the pinned checkout's real ``bgp.federation.protected_contract``.

    This is the module whose ``sign``/``verify``/``encode``/``sha256`` this
    example calls directly — the real NetClaw signing primitive, not a
    reimplementation.
    """
    checkout = ensure_checkout()
    protocol_mcp = checkout / "mcp-servers" / "protocol-mcp"
    if not protocol_mcp.is_dir():
        raise NetClawUnavailable(
            f"pinned checkout at {checkout} has no mcp-servers/protocol-mcp — "
            "wrong commit, or the repository layout changed"
        )
    path_str = str(protocol_mcp)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)
    try:
        from bgp.federation import protected_contract  # type: ignore
        from bgp.federation import named_delegation  # noqa: F401  (import proves the schema loads)
    except ImportError as exc:
        raise NetClawUnavailable(
            f"pinned NetClaw checkout imported but bgp.federation.protected_contract "
            f"failed to import (missing 'cryptography'?): {exc}"
        ) from exc
    return protected_contract
