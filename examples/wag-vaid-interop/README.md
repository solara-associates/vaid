# WAG x VAID: composing a workload-identity grant with a delegation chain

A runnable example for the WIMSE list, showing
[draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/)
(WAG) composed with a VAID delegation chain.

## What this demonstrates

- **Unit 2 — WAG grant.** Agent B authenticates as a workload to a
  Workload Identity Provider and obtains a WAG assertion; a relying party
  verifies it against the WIP's own keys and recovers B's `(iss, sub)`
  identity (`wag.py`).
- **Unit 3 — composition.** Agent A's VAID is a *root*, minted over a
  verified SPIFFE SVID through the existing, unmodified `vaid_spiffe` path.
  Agent B's VAID is a **child of A's**, minted through the unmodified
  `vaid_mint.mint_child` attenuation path with a `scope_boundary` strictly
  narrower than A's — the existing gate enforces that, this example does not
  reimplement it (`compose.py`).
- **Unit 4 — evidence.** A separate execution-provenance receipt layer
  (`nti.wimse.interop/1`) records each standing check as its own receipt,
  never a rewrite of an earlier one (`evidence.py`).
- **Unit 5 — withdrawal.** Cascade revocation of the delegation chain, and a
  fail-closed check when revocation state is lost, bound against the
  evidence receipt rather than a bare timestamp (`demo.py`).

Everything composes **unmodified** `vaid-mint` and `vaid-spiffe` from this
repo — no core VAID code is changed for this example.

## Run it

```bash
cd examples/wag-vaid-interop
python3 -m venv .venv
source .venv/bin/activate
pip install -e ../../python/vaid-pop -e ../../python/vaid-mint -e ../../python/vaid-spiffe
pip install -e .
python demo.py        # runnable end-to-end narration (hermetic by default)
pytest tests/ -q      # the same properties, asserted (hermetic, no Docker needed)
```

The hermetic path runs everything locally: a local/dev SVID (`devpki.py`),
an in-process WAG Authorization Server stub (`wag.py`), and an in-process
VAID mint/issuer with an explicit revocation backend. No network call, no
real SPIRE, no real Authorization Server. See each module's docstring for
exactly what is stubbed.

## Running over real SPIRE instead of the local CA stub

By default, `demo.py` and `tests/` mint Agent A's root VAID over a local,
in-process CA stub (`devpki.py`) — no network, no Docker. To instead mint it
over a real SPIRE-issued SVID (requires Docker; pulls and runs the real
`spire-server`/`spire-agent` images):

```bash
./spire/run_real_spire.sh              # stands up real SPIRE, fetches a real SVID, writes spire/out/
WAG_REAL_SPIRE_DIR=spire/out python demo.py
pytest tests/ -q                       # test_real_spire.py runs (not skipped) once spire/out/ exists
```

`spire/run_real_spire.sh` tears the SPIRE server/agent containers down after
fetching; `spire/out/` persists so the harness doesn't need a live Workload
API connection of its own.

This worked example backs a post to the WIMSE mailing list.
