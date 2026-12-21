"""Tests for the delegation-reference extension.

Two things are being proved, and they are different. The first is that the
extension does what it says on ATIF's own terms: the official SDK round-trips
it, hydration preserves it, a reader that ignores it loses nothing. The second
is that reading it is a real check and not a restatement of the producer's claim
-- the mismatch tests fail only because the signed record disagrees.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import atif
from atif_vaid_delegation import (
    BUNDLE_NAMESPACE,
    NAMESPACE,
    DelegationRef,
    DelegationVerification,
    check_document,
    get_delegation,
    iter_references,
    load_records,
    record_digest,
    resolve_delegation,
    set_delegation,
)

EXAMPLE = Path(__file__).resolve().parents[1] / "example" / "delegated-support-run.atif.jsonl"


@pytest.fixture(scope="module")
def lines() -> list[dict]:
    return [json.loads(line) for line in EXAMPLE.read_text().splitlines() if line.strip()]


# --- the payload shape -----------------------------------------------------


def test_set_then_get_round_trips_every_field() -> None:
    ref = DelegationRef(
        record_id="r1",
        record_type="vaid",
        parent_record_id="r0",
        chain_depth=1,
        scope=["sub-acme/support/"],
        capabilities=["support.reply"],
        uri="https://example.test/r1",
        digest="urn:sha256:" + "0" * 64,
        verification=DelegationVerification(
            status="verified", verifier="v", verified_time="2026-12-21T09:00:00Z"
        ),
    )
    step: dict = {"source": "agent"}
    set_delegation(step, ref)
    assert get_delegation(step) == ref


def test_absent_namespace_reads_as_none() -> None:
    assert get_delegation({"source": "agent"}) is None
    assert get_delegation({"source": "agent", "extensions": {}}) is None


def test_a_present_but_malformed_payload_raises_rather_than_reading_as_absent() -> None:
    with pytest.raises(ValueError):
        get_delegation({"extensions": {NAMESPACE: "not-an-object"}})


def test_optional_fields_are_omitted_not_nulled() -> None:
    """ATIF's writer rule: omit an optional field rather than write a zero value."""
    payload = DelegationRef(record_id="r1").to_json_dict()
    assert payload == {"record_id": "r1"}


def test_resolution_is_action_then_step_then_trajectory() -> None:
    action: dict = {}
    step: dict = {}
    trajectory: dict = {}
    set_delegation(trajectory, DelegationRef(record_id="t"))
    assert resolve_delegation(action, step, trajectory).record_id == "t"
    set_delegation(step, DelegationRef(record_id="s"))
    assert resolve_delegation(action, step, trajectory).record_id == "s"
    set_delegation(action, DelegationRef(record_id="a"))
    assert resolve_delegation(action, step, trajectory).record_id == "a"
    assert resolve_delegation(None, None, None) is None


# --- ATIF interoperability -------------------------------------------------


def test_the_official_sdk_round_trips_the_extension(tmp_path: Path) -> None:
    document = atif.load(EXAMPLE)
    out = tmp_path / "round-trip.atif.jsonl"
    atif.dump(document, out)
    before = [json.loads(line) for line in EXAMPLE.read_text().splitlines()]
    after = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(_namespaced(before)) == 7  # one bundle plus six references, not vacuous
    assert _namespaced(after) == _namespaced(before)


def test_hydration_preserves_the_extension(tmp_path: Path) -> None:
    hydrated = atif.hydrate(atif.load(EXAMPLE), recompute=True)
    out = tmp_path / "hydrated.atif.jsonl"
    atif.dump(hydrated, out)
    after = [json.loads(line) for line in out.read_text().splitlines()]
    before = [json.loads(line) for line in EXAMPLE.read_text().splitlines()]
    assert len(_namespaced(before)) == 7  # not vacuous
    assert _namespaced(after) == _namespaced(before)


def test_a_reader_that_ignores_the_namespace_sees_a_valid_document(
    tmp_path: Path, lines: list[dict]
) -> None:
    """The zero-cost claim, made checkable: strip every trace of the extension
    and the remaining document is still exactly the trajectory that was run."""
    stripped = json.loads(json.dumps(lines))
    stripped = [r for r in stripped if (r.get("extension") or {}).get("namespace") != BUNDLE_NAMESPACE]
    for record in stripped:
        for payload in _payloads(record):
            payload.get("extensions", {}).pop(NAMESPACE, None)
            if payload.get("extensions") == {}:
                payload.pop("extensions")
    out = tmp_path / "stripped.atif.jsonl"
    out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in stripped))
    findings = []
    atif.load(out, on_finding=findings.append)
    assert findings == []
    assert not _namespaced(stripped)


# --- reading a reference is a check, not a restatement ----------------------


def test_every_reference_in_the_captured_run_verifies() -> None:
    checks = check_document(EXAMPLE)
    assert len(checks) == 6
    assert all(c.ok for c in checks), [str(f) for c in checks for f in c.findings]
    assert {c.chain_verdict for c in checks} == {"attenuated"}


def test_the_six_attach_points_are_the_ones_the_rfc_defines(lines: list[dict]) -> None:
    assert [location for location, _ in iter_references(lines)] == [
        "trajectory[traj-orchestrator-1]",
        "trajectory[traj-worker-1]",
        "trajectory[traj-orchestrator-1].step[2]",
        "trajectory[traj-orchestrator-1].step[2].action[act-2-delegate]",
        "trajectory[traj-worker-1].step[1]",
        "trajectory[traj-worker-1].step[1].action[act-w1-escalate]",
    ]


@pytest.mark.parametrize(
    "field,value,expected",
    [
        ("scope", ["sub-acme/"], "scope mismatch"),
        ("capabilities", ["support.read", "support.reply"], "capability mismatch"),
        ("chain_depth", 0, "chain_depth mismatch"),
        ("digest", "urn:sha256:" + "0" * 64, "digest mismatch"),
        ("parent_record_id", None, "parent mismatch"),
    ],
)
def test_an_overstated_claim_is_caught_against_the_signed_record(
    tmp_path: Path, lines: list[dict], field: str, value: object, expected: str
) -> None:
    tampered = json.loads(json.dumps(lines))
    for record in tampered:
        if record.get("type") == "trajectory" and record["trajectory_id"] == "traj-worker-1":
            payload = record["trajectory"]["extensions"][NAMESPACE]
            if value is None:
                payload.pop(field)
            else:
                payload[field] = value
    out = tmp_path / "tampered.atif.jsonl"
    out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in tampered))
    messages = [f.message for c in check_document(out) for f in c.findings]
    assert any(expected in m for m in messages), messages


def test_an_unresolvable_reference_is_an_error_not_a_pass(
    tmp_path: Path, lines: list[dict]
) -> None:
    tampered = json.loads(json.dumps(lines))
    for record in tampered:
        if record.get("type") == "trajectory" and record["trajectory_id"] == "traj-worker-1":
            record["trajectory"]["extensions"][NAMESPACE]["record_id"] = "no-such-record"
    out = tmp_path / "unresolved.atif.jsonl"
    out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in tampered))
    verdicts = {c.chain_verdict for c in check_document(out)}
    assert "unresolved" in verdicts


def test_an_inauthentic_record_does_not_read_as_attenuated(
    tmp_path: Path, lines: list[dict]
) -> None:
    """Flip one byte of the worker's kernel signature. Nothing about the ATIF
    record changes, and the verdict must stop being ATTENUATED."""
    tampered = json.loads(json.dumps(lines))
    for record in tampered:
        if (record.get("extension") or {}).get("namespace") == BUNDLE_NAMESPACE:
            for document in record["extension"]["data"]["records"]:
                if document["parent_vaid"] is not None:
                    document["kernel_signature"][0] ^= 0x01
    out = tmp_path / "inauthentic.atif.jsonl"
    out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in tampered))
    verdicts = {c.chain_verdict for c in check_document(out)}
    assert verdicts == {"inauthentic"}, verdicts


def test_the_bundle_carries_a_kernel_key_and_both_records(lines: list[dict]) -> None:
    records, kernel_key = load_records(lines)
    assert len(records) == 2
    assert kernel_key is not None and len(kernel_key) == 32


def test_the_digest_is_over_the_record_as_presented(lines: list[dict]) -> None:
    records, _ = load_records(lines)
    for record in records.values():
        assert record_digest(record).startswith("urn:sha256:")
        assert len(record_digest(record)) == len("urn:sha256:") + 64


def _payloads(record: dict) -> list[dict]:
    out: list[dict] = []
    for key in ("trajectory", "session", "step"):
        if isinstance(record.get(key), dict):
            out.append(record[key])
    step = record.get("step")
    if isinstance(step, dict):
        out.extend(a for a in step.get("actions") or [] if isinstance(a, dict))
    return out


def _namespaced(records: list[dict]) -> list[dict]:
    """Every delegation payload in a document, in file order."""
    found: list[dict] = []
    for record in records:
        extension = record.get("extension") or {}
        if extension.get("namespace") == BUNDLE_NAMESPACE:
            found.append(extension["data"])
        for payload in _payloads(record):
            value = (payload.get("extensions") or {}).get(NAMESPACE)
            if value is not None:
                found.append(value)
    return found


# --- the prose and the capture must not drift apart ------------------------


def test_the_readme_quotes_the_captured_run_and_not_a_previous_one() -> None:
    """Re-running the capture mints fresh keys, so every identifier and digest in
    the example changes. The README quotes them verbatim, and so does the issue
    this prototype supports. This test is the mechanism that stops a re-capture
    from leaving that prose quoting a run nobody can check: if it fails, re-sync
    the quoted identifiers from the new example.
    """
    import re

    readme = (EXAMPLE.parents[1] / "README.md").read_text()
    captured = EXAMPLE.read_text()
    quoted = set(
        re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", readme)
    ) | set(re.findall(r"urn:sha256:[0-9a-f]{64}", readme))
    assert len(quoted) == 4, quoted  # two record ids, two digests, not vacuous
    assert [q for q in quoted if q not in captured] == []
