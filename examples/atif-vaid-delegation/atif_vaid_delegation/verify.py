"""Read an ATIF document's delegation references and check them against the
signed records, offline.

The point of the reference is that a reader does not have to take the
trajectory's word for anything. This module does the second half: it resolves
each ``DelegationRef`` to the VAID document it names, verifies that document's
chain with the reference verifier (``vaid_mint.chain.verify_chain``, Ed25519, no
network, no issuer callback), and then compares what the ATIF record *claimed*
about scope, capabilities and depth against what the signed record *says*.

A disagreement between the two is reported as a finding and is the interesting
case: it is exactly the failure a trajectory with no reference cannot express.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any, Iterator, Mapping

from vaid_mint.chain import ChainVerification, PresentedBundle, verify_chain

from .extension import NAMESPACE, DelegationRef, get_delegation, record_digest

#: Namespace of the standalone ``ExtensionRecord`` line that carries the signed
#: records a document's references resolve against. ATIF allows such a line
#: anywhere after line 1 in both document types and requires consolidators to
#: pass it through untouched (SPEC.md, Extension Layers, layer 2).
BUNDLE_NAMESPACE = "associates.solara.vaid.delegation.records"


@dataclasses.dataclass(frozen=True)
class Finding:
    """One disagreement, in the ATIF SDK's own ``Finding`` idiom."""

    severity: str  # "ERROR" | "WARNING"
    location: str
    message: str

    def __str__(self) -> str:
        return f"{self.severity} {self.location}: {self.message}"


@dataclasses.dataclass(frozen=True)
class ReferenceCheck:
    """The verdict for one reference found in the document."""

    location: str
    record_id: str
    chain_verdict: str
    findings: tuple[Finding, ...]

    @property
    def ok(self) -> bool:
        return self.chain_verdict == ChainVerification.ATTENUATED.value and not [
            f for f in self.findings if f.severity == "ERROR"
        ]


def load_records(lines: list[Mapping[str, Any]]) -> tuple[dict[str, dict], bytes | None]:
    """Pull the signed-record bundle out of the document's extension lines."""
    records: dict[str, dict] = {}
    kernel_key: bytes | None = None
    for record in lines:
        if record.get("type") != "extension":
            continue
        extension = record.get("extension") or {}
        if extension.get("namespace") != BUNDLE_NAMESPACE:
            continue
        data = extension.get("data") or {}
        for document in data.get("records", []):
            records[str(document["vaid_id"])] = dict(document)
        key_hex = data.get("kernel_public_key_hex")
        if key_hex:
            kernel_key = bytes.fromhex(str(key_hex))
    return records, kernel_key


def iter_references(
    lines: list[Mapping[str, Any]],
) -> Iterator[tuple[str, DelegationRef]]:
    """Every delegation reference in the document, with a readable location.

    Walks the three attach points the RFC proposes -- trajectory, step, action --
    rather than searching for the namespace anywhere it might appear, so a
    reference written somewhere the proposal does not define it is not silently
    honoured by this reader.
    """
    for record in lines:
        kind = record.get("type")
        if kind == "trajectory":
            trajectory_id = record.get("trajectory_id", "?")
            ref = get_delegation(record.get("trajectory") or {})
            if ref is not None:
                yield f"trajectory[{trajectory_id}]", ref
        elif kind == "step":
            trajectory_id = record.get("trajectory_id", "?")
            step = record.get("step") or {}
            step_id = step.get("step_id", "?")
            ref = get_delegation(step)
            if ref is not None:
                yield f"trajectory[{trajectory_id}].step[{step_id}]", ref
            for action in step.get("actions") or []:
                action_ref = get_delegation(action)
                if action_ref is not None:
                    yield (
                        f"trajectory[{trajectory_id}].step[{step_id}]"
                        f".action[{action.get('action_id', '?')}]",
                        action_ref,
                    )


def check_reference(
    location: str,
    ref: DelegationRef,
    records: Mapping[str, dict],
    kernel_key: bytes | None,
) -> ReferenceCheck:
    """Verify one reference against the signed record it names."""
    findings: list[Finding] = []
    record = records.get(ref.record_id)
    if record is None:
        return ReferenceCheck(
            location,
            ref.record_id,
            "unresolved",
            (
                Finding(
                    "ERROR",
                    location,
                    f"record_id {ref.record_id} resolves to no presented record",
                ),
            ),
        )

    if kernel_key is None:
        return ReferenceCheck(
            location,
            ref.record_id,
            "unverifiable",
            (
                Finding(
                    "ERROR",
                    location,
                    "no kernel public key presented; chain authenticity not checked",
                ),
            ),
        )

    # 1. The record, and every ancestor it names, verified offline.
    bundle = PresentedBundle(list(records.values()))
    verdict = verify_chain(kernel_key, record, bundle)

    # 2. The digest the reference carries is the record that was resolved.
    if ref.digest is not None:
        actual = record_digest(record)
        if actual != ref.digest:
            findings.append(
                Finding(
                    "ERROR",
                    location,
                    f"digest mismatch: reference says {ref.digest}, record is {actual}",
                )
            )

    # 3. What ATIF claimed about the authority matches what the record grants.
    signed_scope = [
        str(entry.get("value"))
        for entry in record.get("scope_boundary") or []
        if isinstance(entry, Mapping)
    ]
    if ref.scope is not None and sorted(ref.scope) != sorted(signed_scope):
        findings.append(
            Finding(
                "ERROR",
                location,
                f"scope mismatch: reference claims {sorted(ref.scope)}, "
                f"signed record grants {sorted(signed_scope)}",
            )
        )
    signed_caps = [str(c) for c in record.get("capability_set") or []]
    if ref.capabilities is not None and sorted(ref.capabilities) != sorted(signed_caps):
        findings.append(
            Finding(
                "ERROR",
                location,
                f"capability mismatch: reference claims {sorted(ref.capabilities)}, "
                f"signed record grants {sorted(signed_caps)}",
            )
        )

    # 4. The reference's lineage claims match the signed lineage.
    signed_parent = record.get("parent_vaid")
    if ref.parent_record_id != (
        str(signed_parent) if signed_parent is not None else None
    ):
        findings.append(
            Finding(
                "ERROR",
                location,
                f"parent mismatch: reference says {ref.parent_record_id}, "
                f"signed parent_vaid is {signed_parent}",
            )
        )
    if ref.chain_depth is not None:
        depth = _signed_depth(record, records)
        if depth != ref.chain_depth:
            findings.append(
                Finding(
                    "ERROR",
                    location,
                    f"chain_depth mismatch: reference says {ref.chain_depth}, "
                    f"presented ancestry is {depth} hops from a root",
                )
            )

    return ReferenceCheck(location, ref.record_id, verdict.value, tuple(findings))


def check_document(path: Path) -> list[ReferenceCheck]:
    """Check every delegation reference in an ATIF NDJSON document."""
    lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    records, kernel_key = load_records(lines)
    return [
        check_reference(location, ref, records, kernel_key)
        for location, ref in iter_references(lines)
    ]


def _signed_depth(record: Mapping[str, Any], records: Mapping[str, dict]) -> int | None:
    """Hops from a root, counted over the presented ancestry only.

    ``None`` when the walk runs out of presented documents, which is the same
    fact ``ChainVerification.UNVERIFIABLE`` reports and must not read as 0.
    """
    depth = 0
    current: Mapping[str, Any] | None = record
    seen: set[str] = set()
    while current is not None:
        parent_id = current.get("parent_vaid")
        if parent_id is None:
            return depth
        parent_id = str(parent_id)
        if parent_id in seen:
            return None
        seen.add(parent_id)
        current = records.get(parent_id)
        depth += 1
    return None


__all__ = [
    "BUNDLE_NAMESPACE",
    "Finding",
    "ReferenceCheck",
    "check_document",
    "check_reference",
    "iter_references",
    "load_records",
]
