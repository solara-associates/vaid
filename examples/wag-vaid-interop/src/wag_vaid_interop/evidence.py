"""Unit 4: an execution-provenance receipt, as a separate observation layer.

Shape: ``nti.wimse.interop/1`` — three top-level fields (``signer_id``,
``attempt_id``, ``receipt_id``) plus a composite ``receiver_observation``
carrying eight sub-fields: ``log_id``, ``source_id``, ``response_digest``,
``recorded_at``, ``observed_through``, ``revoked_at``, ``arrivals``,
``submission_sealed``. ``revoked_at`` and ``recorded_at`` both live inside
``receiver_observation`` in this schema, which is what lets a withdrawal
(Unit 5) be bound against a receipt rather than against a bare timestamp.

**A separate layer, not a state-machine change.** Emitting a receipt reads
the WAG assertion's verified identity and the VAID child document already
produced by ``compose.py`` — it mutates nothing in either. A standing check
made at one moment is recorded as one receipt; a later re-check (e.g. after
revocation, or after the lineage resolver loses state) is a SEPARATE receipt
with its own ``receiver_observation``, never a rewrite of the earlier one —
a receipt that could rewrite itself on revocation would erase the evidence
of the gap Unit 5 demonstrates (see ``demo.py``).

**Two fields beyond the confirmed eight.** ``receiver_observation.verdict``
(the ``VaidVerdict`` wire string) and the top-level ``actor_act`` (the RFC
8693 act claim) are this harness's own additions, carried because the demo
needs a human-readable verdict and the WAG-identity binding somewhere, and
the profile's ``receiver_observation`` is described as free-form beyond its
named fields. They are not part of the confirmed ``nti.wimse.interop/1``
shape and FIELD-BINDINGS.md flags them as such.
"""

from __future__ import annotations

import datetime
import hashlib
import uuid
from dataclasses import dataclass


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Receipt:
    """``nti.wimse.interop/1``-shaped execution-provenance receipt."""

    #: Who signed/produced the execution — here, the VAID actually governing
    #: the action: B's child ``vaid_id`` (not B's WAG ``sub``), because the
    #: VAID is the credential a verifier checks standing against at the time
    #: of the receipt; the WAG identity is recorded separately, in
    #: ``receiver_observation.source_id`` and in ``actor_act``.
    signer_id: str
    #: One execution attempt. A signer may retry; each attempt gets a fresh id.
    attempt_id: str
    #: This receipt's own id.
    receipt_id: str
    #: The confirmed composite: log_id, source_id, response_digest,
    #: recorded_at, observed_through, revoked_at, arrivals,
    #: submission_sealed — plus this harness's own ``verdict`` addition.
    receiver_observation: dict
    #: The RFC 8693 act claim this receipt's signer was acting under, carried
    #: alongside the profile's own fields (by-reference binding, as in
    #: compose.py). This harness's own addition, not a confirmed field.
    actor_act: dict


def emit_receipt(
    *,
    child_vaid: dict,
    act_claim: dict,
    verdict_code: str,
    revoked_at: str | None = None,
    submission_sealed: bool = True,
    arrivals: int = 1,
    observed_through: str = "vaid_mint.verify.verify_vaid_standing_bound",
    attempt_id: str | None = None,
) -> Receipt:
    """Emit one receipt for one observation of the standing of
    ``child_vaid``, as computed by the relying party (``verdict_code``, a
    :class:`vaid_mint.verify.VaidVerdict` wire string) at the moment of
    observation.

    ``revoked_at``: pass the VAID chain's own revocation timestamp when the
    observer knows one (``None`` when standing is not revoked, or when
    revocation state could not be resolved at all — see
    ``submission_sealed``).

    ``submission_sealed``: ``True`` when the observer's view of the VAID's
    revocation/lineage state was fully resolved at observation time (the
    "sealed" condition); ``False`` when that state was unavailable (e.g. the
    lineage resolver lost its state) — the condition under which
    :class:`vaid_mint.verify.VaidVerdict` reads INDETERMINATE, never VALID,
    and under which ``revoked_at`` itself cannot be known either, sealed or
    not.
    """
    recorded_at = _now_iso()
    act = act_claim.get("act", {})
    source_id = f"{act.get('iss', '')}/{act.get('sub', '')}"
    response_digest = hashlib.sha256(
        f"{child_vaid['vaid_id']}|{verdict_code}|{recorded_at}".encode()
    ).hexdigest()

    receiver_observation = {
        "log_id": uuid.uuid4().hex,
        "source_id": source_id,
        "response_digest": response_digest,
        "recorded_at": recorded_at,
        "observed_through": observed_through,
        "revoked_at": revoked_at,
        "arrivals": arrivals,
        "submission_sealed": submission_sealed,
        "verdict": verdict_code,
    }

    return Receipt(
        signer_id=child_vaid["vaid_id"],
        attempt_id=attempt_id or uuid.uuid4().hex,
        receipt_id=uuid.uuid4().hex,
        receiver_observation=receiver_observation,
        actor_act=act_claim,
    )
