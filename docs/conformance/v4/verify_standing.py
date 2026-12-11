"""Standing (expiry) check for this pack's v2 validity window, run in two modes.

Deliberately separate from verify_fixtures.py (which only checks signatures
and revocation) because this is the one property that is a function of time
rather than of the bytes in each file: whether a badge's expires_at covers
the instant a caller is checking at. Imports nothing from vaid_mint/vaid_pop
-- just a plain RFC 3339 comparison, mirroring vaid_mint.document.is_expired's
documented rule (now > expires_at is expired; live AT expires_at).

Two modes, both reading the same six fixtures:

- fixed:  "now" for each case is the timestamp already embedded in that
          fixture (its request's x-synthera-timestamp where one exists, else
          its own issued_at) -- what replaying the pack byte-for-byte checks.
- live:   "now" is a single instant supplied by the caller, simulating a real
          clock read during a live run against Habiru's service.

Usage:
  python3 verify_standing.py fixed  <fixtures-dir>
  python3 verify_standing.py live   <fixtures-dir> <ISO-8601 instant>
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

EXPECTED = {
    "valid_single_hop": "VALID",
    "valid_one_hop_delegation": "VALID",
    "expired_badge": "NOT_AUTHORISED",
    "revoked_before_action": "REVOKED",  # standing is VALID; REVOKED is layered on top by revocation_status, not by expiry
    "scope_widened_on_delegation": "NOT_AUTHORISED",  # no child VAID minted; not an expiry question
    "incomplete_chain": "UNAVAILABLE",  # lineage, not expiry
}


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def is_expired(expires_at: str, now: datetime) -> bool:
    return now.astimezone(timezone.utc) > _parse(expires_at)


def badge_of(data: dict) -> dict | None:
    for key in ("vaid_document", "root_vaid_document", "child_vaid_document"):
        if data.get(key) is not None:
            return data[key]
    return None


def embedded_now(data: dict, badge: dict) -> datetime:
    req = data.get("request")
    if req is not None:
        return _parse(req["headers"]["x-synthera-timestamp"])
    return _parse(badge["issued_at"])


def main():
    mode = sys.argv[1]
    fixtures_dir = Path(sys.argv[2])
    live_now = _parse(sys.argv[3]) if mode == "live" else None

    results = []
    for path in sorted(fixtures_dir.glob("*.json")):
        if path.name == "revocation-list.json":
            continue
        data = json.loads(path.read_text())
        case = data["case"]
        badge = badge_of(data)

        if badge is None:
            # scope_widened_on_delegation: no child VAID exists to check standing on.
            results.append((case, "n/a (no badge issued)", EXPECTED[case], True))
            continue

        now = live_now if mode == "live" else embedded_now(data, badge)
        expired = is_expired(badge["expires_at"], now)
        observed = "EXPIRED" if expired else "VALID-STANDING"

        # Only expired_badge is expected to be expired by expiry alone within
        # this window; everything else with a badge must stand.
        expect_expired = case == "expired_badge"
        ok = expired == expect_expired
        results.append((case, f"{observed} (now={now.isoformat()}, expires_at={badge['expires_at']})", EXPECTED[case], ok))

    print(f"== mode: {mode} ==")
    all_ok = True
    for case, detail, expected_assessment, ok in results:
        all_ok &= ok
        print(f"{'OK ' if ok else 'FAIL'} {case:35s} {detail}  (expected authority_assessment={expected_assessment})")
    print(f"\n{'ALL OK' if all_ok else 'FAILURES PRESENT'}")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
