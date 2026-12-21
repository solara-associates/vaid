"""The ATIF v2.0 extension payload for a delegation-record reference.

This module carries the exact wire shape the companion RFC proposes promoting to
an optional first-class ``delegation`` field on ``Trajectory``, ``Step`` and
``Action``. Until (or unless) that happens, the same object travels inside ATIF's
existing ``extensions`` map under one reverse-DNS namespace, which is the route
the ATIF spec already sanctions for vendor metadata (SPEC.md, Extensions Model).

Nothing here depends on ``pydantic``: ATIF's typed ``atif.v2`` models require it,
but a producer writing NDJSON and a reader checking a reference both work on
plain dicts, and an extension that cannot be read without an optional extra is an
extension most readers will not read.
"""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any, Mapping, MutableMapping

#: Reverse-DNS namespace for this extension, as ATIF requires of every
#: ``extensions`` key. Reverse-DNS of ``solara.associates``, plus the subject.
NAMESPACE = "associates.solara.vaid.delegation"

#: Value of ``DelegationRef.record_type`` for a VAID document. Open vocabulary:
#: the field exists so a deployment using some other signed delegation format
#: names it rather than leaving a reader to guess from the reference's shape.
RECORD_TYPE_VAID = "vaid"


@dataclasses.dataclass(frozen=True)
class DelegationVerification:
    """What the ATIF producer itself established about the referenced record.

    A producer that merely copied a reference out of a request header MUST write
    ``status="unverified"``. The three states are kept apart because a reader
    that collapses them reports *authority verified* when it means *authority
    not checked* -- the same conflation VAID's own ``ChainVerification`` keeps
    six separate states to avoid.
    """

    status: str  # "verified" | "unverified" | "failed" | <other lowercase>
    verifier: str | None = None
    verified_time: str | None = None
    reason: str | None = None

    def to_json_dict(self) -> dict[str, Any]:
        return _drop_none(dataclasses.asdict(self))

    @classmethod
    def from_json_dict(cls, data: Mapping[str, Any]) -> DelegationVerification:
        return cls(
            status=str(data["status"]),
            verifier=_opt_str(data.get("verifier")),
            verified_time=_opt_str(data.get("verified_time")),
            reason=_opt_str(data.get("reason")),
        )


@dataclasses.dataclass(frozen=True)
class DelegationRef:
    """A reference to the signed delegation record a hop acted under.

    The reference is not itself the authority. ``record_id`` names a record; the
    optional ``scope`` and ``capabilities`` restate what that record grants so a
    warehouse can filter without dereferencing anything. A reader that needs to
    *rely* on the narrowing resolves the record and checks it -- see
    ``verify.py``. Restating a claim is cheap and useful; believing it is not
    the same act.
    """

    record_id: str
    record_type: str | None = None
    parent_record_id: str | None = None
    chain_depth: int | None = None
    scope: list[str] | None = None
    capabilities: list[str] | None = None
    uri: str | None = None
    digest: str | None = None
    verification: DelegationVerification | None = None

    def to_json_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "record_id": self.record_id,
            "record_type": self.record_type,
            "parent_record_id": self.parent_record_id,
            "chain_depth": self.chain_depth,
            "scope": list(self.scope) if self.scope is not None else None,
            "capabilities": (
                list(self.capabilities) if self.capabilities is not None else None
            ),
            "uri": self.uri,
            "digest": self.digest,
            "verification": (
                self.verification.to_json_dict() if self.verification else None
            ),
        }
        return _drop_none(data)

    @classmethod
    def from_json_dict(cls, data: Mapping[str, Any]) -> DelegationRef:
        verification = data.get("verification")
        return cls(
            record_id=str(data["record_id"]),
            record_type=_opt_str(data.get("record_type")),
            parent_record_id=_opt_str(data.get("parent_record_id")),
            chain_depth=(
                int(data["chain_depth"]) if data.get("chain_depth") is not None else None
            ),
            scope=_opt_str_list(data.get("scope")),
            capabilities=_opt_str_list(data.get("capabilities")),
            uri=_opt_str(data.get("uri")),
            digest=_opt_str(data.get("digest")),
            verification=(
                DelegationVerification.from_json_dict(verification)
                if isinstance(verification, Mapping)
                else None
            ),
        )


def set_delegation(target: MutableMapping[str, Any], ref: DelegationRef) -> None:
    """Write ``ref`` into ``target["extensions"][NAMESPACE]``.

    ``target`` is an ATIF ``Trajectory``, ``Step`` or ``Action`` payload as a
    plain dict. Mirrors ``atif.v2.extensions.set_v1_compat`` in shape so an ATIF
    reader meets a familiar idiom.
    """
    extensions = target.setdefault("extensions", {})
    extensions[NAMESPACE] = ref.to_json_dict()


def get_delegation(target: Mapping[str, Any]) -> DelegationRef | None:
    """Read ``target["extensions"][NAMESPACE]``, or ``None`` when absent.

    Returns ``None`` for an absent namespace. A present-but-malformed payload
    raises, rather than reading as absent: a reference that cannot be parsed is
    not the same fact as a hop that carried none, and ATIF's own lenient-reader
    rule is about unknown fields, not about a namespace this reader claims to
    understand.
    """
    extensions = target.get("extensions")
    if not isinstance(extensions, Mapping):
        return None
    payload = extensions.get(NAMESPACE)
    if payload is None:
        return None
    if not isinstance(payload, Mapping):
        raise ValueError(
            f"{NAMESPACE} payload is {type(payload).__name__}, not a JSON object"
        )
    return DelegationRef.from_json_dict(payload)


def resolve_delegation(
    action: Mapping[str, Any] | None,
    step: Mapping[str, Any] | None,
    trajectory: Mapping[str, Any] | None,
) -> DelegationRef | None:
    """The reference in force for one action, most specific first.

    Action, then Step, then Trajectory -- the same fallback ATIF already defines
    for ``Trajectory.principal`` (SPEC.md: "when omitted, consumers MAY fall back
    to the parent trajectory or ``Session.principal``"). Stated as code so the
    precedence is one implementation rather than one per reader.
    """
    for level in (action, step, trajectory):
        if level is None:
            continue
        ref = get_delegation(level)
        if ref is not None:
            return ref
    return None


def record_digest(record: Mapping[str, Any]) -> str:
    """``urn:sha256:<hex>`` over RFC 8785 (JCS) of ``record``.

    JCS, not ``json.dumps``, because the digest has to be reproducible by a
    reader that re-serialized the record on the way in. Note this covers the
    record *as presented*, signature included -- it is not VAID's own signing
    digest, which nulls ``kernel_signature`` first.
    """
    import rfc8785  # lazily: only a producer computing digests needs it

    return "urn:sha256:" + hashlib.sha256(rfc8785.dumps(dict(record))).hexdigest()


def _drop_none(data: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


def _opt_str(value: Any) -> str | None:
    return None if value is None else str(value)


def _opt_str_list(value: Any) -> list[str] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"expected a JSON array, got {type(value).__name__}")
    return [str(v) for v in value]


__all__ = [
    "NAMESPACE",
    "RECORD_TYPE_VAID",
    "DelegationRef",
    "DelegationVerification",
    "get_delegation",
    "record_digest",
    "resolve_delegation",
    "set_delegation",
]
