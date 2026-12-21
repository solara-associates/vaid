# ATIF + VAID: a delegation-record reference

A prototype ATIF extension for an optional reference to a signed delegation
record, with an offline verifier and a real signed example trajectory.

[ATIF](https://github.com/harbor-framework/atif) (the Agent Trajectory
Interchange Format) records what an agent did. This prototype adds the authority
it did it under: each trajectory, step and action can carry a reference to the
signed, attenuated delegation record the hop was acting on. The reference
travels under one reverse-DNS namespace in ATIF's existing `extensions` map,
which is the route the ATIF spec already sanctions for vendor metadata.

It was built to support
[harbor-framework/atif#45](https://github.com/harbor-framework/atif/issues/45),
which proposes an optional first-class `delegation` field on `Trajectory`, `Step`
and `Action`, so that the proposal could be checked rather than asserted: the
shape in the issue is the shape this code writes, and the claims in the issue are
the assertions these tests make.

Status: a prototype, not a product and not an ATIF feature. It is here to be read
and run. It will track whatever the ATIF maintainers decide, including a decision
not to take the field forward.

## What is in here

- `atif_vaid_delegation/extension.py` : the payload (`DelegationRef`,
  `DelegationVerification`), the namespace, and `get` / `set` / `resolve`
  helpers. Plain dataclasses on plain ATIF dicts, with no `pydantic` required,
  because an extension that cannot be read without an optional extra is an
  extension most readers will not read.
- `atif_vaid_delegation/verify.py` : the offline reader. It resolves a reference
  to the signed record it names, verifies that record's chain with
  `vaid_mint.chain.verify_chain` (Ed25519, no network call, no callback to the
  issuer), and then compares what the ATIF record *claimed* about scope,
  capabilities, depth and digest against what the signed record *says*. A
  disagreement is reported as a finding, and that is the interesting case: it is
  exactly the failure a trajectory with no reference cannot express.
- `capture_real_run.py` : the capture that produced the example. It mints a root
  VAID, delegates a narrower child to a worker, has the worker attempt to
  delegate wider than it holds and records the mint's refusal, verifies the chain
  offline, writes the ATIF document, reads it back and checks every reference,
  then runs a tampering negative control.
- `tests/test_extension.py` : 20 tests over the payload, ATIF interoperability
  (official SDK round-trip, hydration, and that a reader ignoring the namespace
  loses nothing) and the mismatch cases.
- `example/delegated-support-run.atif.jsonl` : the captured document. Two
  trajectories, six attach points carrying a reference, and the signed records
  and kernel public key they resolve against, so the file is self-contained and
  checkable by anyone with no access to anything of ours.
- `VERIFICATION.txt` : the recorded output of the run that produced the committed
  example, with the package versions it ran against.

## Running it

From this directory:

```sh
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
pytest tests -q
atif validate --strict example/delegated-support-run.atif.jsonl
python capture_real_run.py   # re-captures: see the note below
```

`requirements.txt` installs `vaid-mint` and `vaid-pop` from PyPI, which is what a
reader outside this repository gets. To run it against this tree instead, which
is what CI does, install those two from `../../python/` first:

```sh
pip install ../../python/vaid-pop ../../python/vaid-mint "atif[cli]" pytest
```

`capture_real_run.py` exits non-zero if any step stops behaving the way its own
output describes, so it cannot rot into a demonstration that no longer
demonstrates anything. Re-running it mints fresh keys, so every identifier and
digest in `example/` changes and no longer matches the ones quoted here or in the
issue. One test guards that, and tells you to re-sync.

## What is real in the capture, and what is not

Real: the mint is VAID's own reference mint holding an Ed25519 kernel key, every
record is signed by it, the attenuation refusal is the mint's own check and the
recorded message is the exception it raised, and chain verification is Ed25519
signature checking over the presented ancestry with no network call and no
callback to the issuer.

Not real: the kernel key is ephemeral, generated for the capture run, so the
document is verifiable by anyone holding the public half embedded in it and is
not a production credential. The trajectory's prose, token counts and timings are
written by the script rather than observed from a live harness. The tenant,
threads and agents are invented. The delegation shape mirrors a production
orchestrator-to-worker delegation, but this is not a recording of a production
service.

## What the committed example contains

Quoted so a reader can check the file in front of them is the one these notes and
the issue describe:

- root record id `3e2e1f31-113b-41cd-bf0d-4617dc2a3667`, digest
  `urn:sha256:2f9280869d10c9dfdecb3d5b4fdc0bd6e471545d3741afb95a6ec3901507f640`
- worker record id `2ee2f558-8dce-453a-8544-144997b39230`, digest
  `urn:sha256:e26092fad78b7ddf5a63afe194773bd972f918a17b8f0ca487f0a4072fdfb404`

## Namespaces used

- `associates.solara.vaid.delegation` : the reference, on a `Trajectory`, `Step`
  or `Action` `extensions` map.
- `associates.solara.vaid.delegation.records` : a standalone `ExtensionRecord`
  line carrying the signed records and the kernel public key the references
  resolve against.

## Related

- The delegation records come from this repository's own mint
  ([`python/vaid-mint`](../../python/vaid-mint)); the chain semantics they obey
  are the ones in [`docs/spec`](../../docs/spec).
- The same ground from the A2A side:
  [`docs/a2a/v1/extension.md`](../../docs/a2a/v1/extension.md) and its reference
  verifier [`python/vaid-a2a`](../../python/vaid-a2a).
- ATIF: https://github.com/harbor-framework/atif

## License

Apache License 2.0, as the rest of this repository: see
[`LICENSE`](../../LICENSE) at the repository root.
