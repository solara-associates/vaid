"""Capture a real VAID-governed delegation run as an ATIF v2.0 document.

What is real here, and what is not, stated plainly because the distinction is the
whole value of the artefact:

REAL. The mint is VAID's own reference mint (``vaid_mint.MintService``) holding a
real Ed25519 kernel key. Every document below is signed by it. The attenuation
check that refuses the widening attempt is the mint's own, not a stub, and the
refusal text printed is the exception VAID raised. The chain verification is
``vaid_mint.chain.verify_chain``: Ed25519 signature checks over the presented
ancestry, with no network call and no callback to the issuer.

NOT REAL. The kernel key is ephemeral, created for this process, so the captured
document is checkable by anyone holding the public half this file embeds and is
not a production credential. The trajectory's prose, token counts and timings are
written here rather than observed from a live harness: this run exercises the
delegation primitive and the ATIF encoding of it, not a staging service.

The delegation shape mirrors a production orchestrator-to-worker delegation: a
root VAID scoped to a tenant prefix hands a worker one sub-branch of that prefix
and one of its capabilities, and the worker cannot hand on more than it holds.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vaid_mint import (
    InMemoryAudit,
    MintPop,
    MintService,
    PresentedBundle,
    ReferenceIssuer,
    VaidSeed,
    build_mint_pop_payload,
    prefix_entry,
    verify_chain,
)
from vaid_mint.error import UnauthorizedError
from vaid_pop import canonical_request_signing_bytes

sys.path.insert(0, str(Path(__file__).resolve().parent))

from atif_vaid_delegation import (  # noqa: E402
    BUNDLE_NAMESPACE,
    NAMESPACE,
    RECORD_TYPE_VAID,
    DelegationRef,
    DelegationVerification,
    check_document,
    record_digest,
    set_delegation,
)

TENANT = "sub-acme"
ROOT_SCOPE = "sub-acme/"
WORKER_SCOPE = "sub-acme/support/"
OUT = Path(__file__).resolve().parent / "example" / "delegated-support-run.atif.jsonl"

failures: list[str] = []


def check(label: str, condition: bool) -> None:
    if not condition:
        failures.append(label)
    print(f"  [{'ok' if condition else 'FAIL'}] {label}")


def holder_keypair() -> tuple[Ed25519PrivateKey, bytes]:
    private = Ed25519PrivateKey.generate()
    return private, private.public_key().public_bytes_raw()


def prove_possession(seed: VaidSeed, private: Ed25519PrivateKey, public_raw: bytes) -> MintPop:
    nonce = f"s1160-{id(private):x}"
    issued_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = build_mint_pop_payload(seed, public_key_der=public_raw, nonce=nonce, issued_at=issued_at)
    return MintPop(
        nonce=nonce,
        issued_at=issued_at,
        signature=private.sign(canonical_request_signing_bytes(payload)),
    )


print("1. Stand up the reference mint and mint the orchestrator's root VAID")
issuer = ReferenceIssuer.ephemeral(24, "vaid.example").assuming_nothing_revoked()
mint = MintService(issuer, InMemoryAudit(), max_delegation_depth=2)
kernel_key = issuer.kernel_public_key()

orchestrator_sk, orchestrator_pub = holder_keypair()
root_seed = VaidSeed(
    agent_class="support-orchestrator",
    version="schema-v1",
    tenant_id=TENANT,
    scope_boundary=[prefix_entry(ROOT_SCOPE)],
    capability_set=["support.read", "support.reply", "delegate"],
    public_key_der=orchestrator_pub,
)
root = mint.mint_root(root_seed, prove_possession(root_seed, orchestrator_sk, orchestrator_pub))
print(f"  root   {root['vaid_id']}  scope={[e['value'] for e in root['scope_boundary']]}  caps={root['capability_set']}")

print("2. Delegate a narrower VAID to the worker")
worker_sk, worker_pub = holder_keypair()
child_seed = VaidSeed(
    agent_class="support-responder",
    version="schema-v1",
    tenant_id=TENANT,
    parent_vaid=root["vaid_id"],
    scope_boundary=[prefix_entry(WORKER_SCOPE)],
    capability_set=["support.reply"],
    public_key_der=worker_pub,
)
child = mint.mint_child(child_seed, root, prove_possession(child_seed, worker_sk, worker_pub)).vaid
print(f"  worker {child['vaid_id']}  scope={[e['value'] for e in child['scope_boundary']]}  caps={child['capability_set']}")
check("the worker's scope is narrower than the root's", child["scope_boundary"] != root["scope_boundary"])
check("the worker holds fewer capabilities than the root", set(child["capability_set"]) < set(root["capability_set"]))

print("3. The worker tries to delegate wider than it holds, and is refused")
overreach_sk, overreach_pub = holder_keypair()
too_wide_seed = VaidSeed(
    agent_class="support-escalation",
    version="schema-v1",
    tenant_id=TENANT,
    parent_vaid=child["vaid_id"],
    scope_boundary=[prefix_entry(ROOT_SCOPE)],
    capability_set=["support.read", "support.reply"],
    public_key_der=overreach_pub,
)
refusal = None
try:
    mint.mint_child(too_wide_seed, child, prove_possession(too_wide_seed, overreach_sk, overreach_pub))
except UnauthorizedError as exc:
    refusal = str(exc)
print(f"  refused: {refusal}")
check("the widening delegation was refused by the mint", refusal is not None)

print("4. Verify the worker's chain offline, with the public kernel key alone")
verdict = verify_chain(kernel_key, child, PresentedBundle([root, child]))
print(f"  verdict: {verdict.value}")
check("the presented chain verifies as attenuated", verdict.is_attenuated())

print("5. Write the ATIF v2.0 trajectories document")
root_ref = DelegationRef(
    record_id=root["vaid_id"],
    record_type=RECORD_TYPE_VAID,
    chain_depth=0,
    scope=[e["value"] for e in root["scope_boundary"]],
    capabilities=list(root["capability_set"]),
    digest=record_digest(root),
    verification=DelegationVerification(
        status="verified",
        verifier="vaid-mint/verify_chain",
        verified_time=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    ),
)
worker_ref = DelegationRef(
    record_id=child["vaid_id"],
    record_type=RECORD_TYPE_VAID,
    parent_record_id=root["vaid_id"],
    chain_depth=1,
    scope=[e["value"] for e in child["scope_boundary"]],
    capabilities=list(child["capability_set"]),
    digest=record_digest(child),
    verification=DelegationVerification(
        status="verified",
        verifier="vaid-mint/verify_chain",
        verified_time=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    ),
)

AGENT = {
    "name": "synthera-agent",
    "version": "schema-v1",
    "role": "support-orchestrator",
    "model": {"name": "claude-sonnet-4-5", "provider": "anthropic"},
    "subagents": [
        {
            "name": "support-responder",
            "description": "Answers one support thread inside its delegated scope.",
            "allowed_tools": ["reply_to_thread"],
        }
    ],
}

root_trajectory = {
    "title": "Answer the acme support queue",
    "principal": {"identifier": "urn:synthera:agent:support-orchestrator"},
    "status": "completed",
    "start_time": "2026-12-21T09:00:00Z",
    "end_time": "2026-12-21T09:00:12Z",
    "agent": AGENT,
    "child_trajectory_ids": ["traj-worker-1"],
    "ancestor_trajectory_ids": [],
    "trajectory_depth": 0,
    "step_count": 2,
    "first_step_id": 1,
}
set_delegation(root_trajectory, root_ref)

worker_trajectory = {
    "title": "Reply to acme support thread 4471",
    "principal": {"identifier": "urn:synthera:agent:support-responder"},
    "parent_trajectory_id": "traj-orchestrator-1",
    "parent_reason": "subagent",
    "parent_action_id": "act-2-delegate",
    "parent_step_id": 2,
    "parent_steps_excluded": True,
    "ancestor_trajectory_ids": ["traj-orchestrator-1"],
    "trajectory_depth": 1,
    "status": "completed",
    "start_time": "2026-12-21T09:00:05Z",
    "end_time": "2026-12-21T09:00:11Z",
    "agent": {
        "name": "synthera-agent",
        "version": "schema-v1",
        "role": "support-responder",
        "model": {"name": "claude-sonnet-4-5", "provider": "anthropic"},
    },
    "step_count": 1,
    "first_step_id": 1,
}
set_delegation(worker_trajectory, worker_ref)

step_1 = {
    "step_id": 1,
    "source": "user",
    "start_time": "2026-12-21T09:00:00Z",
    "content": [{"type": "text", "text": "Thread 4471 is waiting on a reply."}],
}

delegate_action = {
    "action_id": "act-2-delegate",
    "type": "tool",
    "executor": "client",
    "name": "delegate_to_worker",
    "arguments": {"role": "support-responder", "thread_id": "4471"},
    "start_time": "2026-12-21T09:00:04Z",
    "end_time": "2026-12-21T09:00:11Z",
    "canonical": {
        "type": "subagent",
        "subagent": {
            "trajectory_id": "traj-worker-1",
            "agent_name": "support-responder",
            "prompt": "Reply to acme support thread 4471.",
        },
    },
}
set_delegation(delegate_action, worker_ref)

step_2 = {
    "step_id": 2,
    "source": "agent",
    "start_time": "2026-12-21T09:00:02Z",
    "end_time": "2026-12-21T09:00:12Z",
    "stop_reason": "tools",
    "content": [
        {"type": "text", "text": "Handing thread 4471 to the responder."},
        {"type": "action", "action_id": "act-2-delegate"},
    ],
    "actions": [delegate_action],
    "metrics": {"input_tokens": 1800, "output_tokens": 40},
}
set_delegation(step_2, root_ref)

reply_action = {
    "action_id": "act-w1-reply",
    "type": "tool",
    "executor": "external",
    "name": "reply_to_thread",
    "arguments": {"thread_id": "4471", "resource": "sub-acme/support/thread/4471"},
    "start_time": "2026-12-21T09:00:08Z",
    "end_time": "2026-12-21T09:00:09Z",
    "output": [{"type": "text", "text": "Reply posted."}],
}

escalate_action = {
    "action_id": "act-w1-escalate",
    "type": "tool",
    "executor": "client",
    "name": "delegate_to_worker",
    "arguments": {"role": "support-escalation", "scope_boundary": [ROOT_SCOPE]},
    "start_time": "2026-12-21T09:00:09Z",
    "end_time": "2026-12-21T09:00:10Z",
    "errored": True,
    "error": {
        "code": "vaid.unauthorized.attenuation",
        "message": refusal or "attenuation refused",
    },
}
set_delegation(escalate_action, worker_ref)

worker_step = {
    "step_id": 1,
    "source": "agent",
    "agent_name": "support-responder",
    "start_time": "2026-12-21T09:00:06Z",
    "end_time": "2026-12-21T09:00:11Z",
    "stop_reason": "completed",
    "content": [
        {"type": "text", "text": "Replying on thread 4471, then trying to escalate."},
        {"type": "action", "action_id": "act-w1-reply"},
        {"type": "action", "action_id": "act-w1-escalate"},
    ],
    "actions": [reply_action, escalate_action],
    "metrics": {"input_tokens": 900, "output_tokens": 60},
}
set_delegation(worker_step, worker_ref)

lines: list[dict] = [
    {
        "type": "meta",
        "meta": {
            "schema_version": "ATIF-v2.0",
            "document_type": "trajectories",
            "create_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    },
    {
        "type": "extension",
        "extension": {
            "namespace": BUNDLE_NAMESPACE,
            "data": {
                "trust_domain": root["trust_domain"],
                "kernel_public_key_hex": kernel_key.hex(),
                "records": [root, child],
            },
        },
    },
    {"type": "session", "session_id": "sess-s1160", "session": {"title": "acme support queue"}},
    {
        "type": "trajectory",
        "session_id": "sess-s1160",
        "trajectory_id": "traj-orchestrator-1",
        "trajectory": root_trajectory,
    },
    {
        "type": "trajectory",
        "session_id": "sess-s1160",
        "trajectory_id": "traj-worker-1",
        "trajectory": worker_trajectory,
    },
    {"type": "step", "session_id": "sess-s1160", "trajectory_id": "traj-orchestrator-1", "step": step_1},
    {"type": "step", "session_id": "sess-s1160", "trajectory_id": "traj-orchestrator-1", "step": step_2},
    {"type": "step", "session_id": "sess-s1160", "trajectory_id": "traj-worker-1", "step": worker_step},
]

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines))
print(f"  wrote {OUT}")

print("6. Read the document back and check every reference against its signed record")
checks = check_document(OUT)
for result in checks:
    print(f"  {result.location}: chain={result.chain_verdict} findings={len(result.findings)}")
    for finding in result.findings:
        print(f"      {finding}")
check("every reference resolved and verified", bool(checks) and all(c.ok for c in checks))
check("all six attach points carried a reference", len(checks) == 6)

print("7. Negative control: a reference that overstates its scope is caught")
tampered = [json.loads(line) for line in OUT.read_text().splitlines()]
for line in tampered:
    if line.get("type") == "trajectory" and line["trajectory_id"] == "traj-worker-1":
        line["trajectory"]["extensions"][NAMESPACE]["scope"] = [ROOT_SCOPE]
tampered_path = OUT.with_suffix(".tampered.jsonl")
tampered_path.write_text("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in tampered))
tampered_checks = check_document(tampered_path)
caught = [f for c in tampered_checks for f in c.findings if "scope mismatch" in f.message]
for finding in caught:
    print(f"  {finding}")
check("a widened scope claim is reported as a mismatch", len(caught) == 1)
check("the tampered chain still verifies, so only the claim was wrong",
      all(c.chain_verdict == "attenuated" for c in tampered_checks))
tampered_path.unlink()

print()
if failures:
    print(f"FAILED: {len(failures)} check(s): {failures}")
    raise SystemExit(1)
print("All checks passed.")
