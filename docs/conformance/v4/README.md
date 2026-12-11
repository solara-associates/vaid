# VAID interop vector pack (v4)

See `CHANGES.md` for what changed from v3: a defect fix in
`valid_one_hop_delegation.json` only. Five of the six fixtures are
byte-identical to v3.

Regenerated deterministically against the public `solara-associates/vaid`
repository, `origin/main` commit `abafcd9`. Pinned to:

- `sig_version` 4 (ADR-0009)
- `docs/spec/encoding.md` revision 3
- commit `abafcd9`

No secrets are in this pack. Every private key used to produce it is a
fixed, published-or-declared test-only seed (see `generate_fixtures.py`);
none has ever been used, or should ever be used, for anything outside
interoperability testing against this pack. Kernel public keys are in the
separate `KEYS.md`.

## Regeneration

```
git clone https://github.com/solara-associates/vaid.git
cd vaid
git checkout abafcd9
python3 -m venv venv && source venv/bin/activate
pip install -e python/vaid-pop -e python/vaid-mint rfc8785 cryptography
cp /path/to/generate_fixtures.py .
python3 generate_fixtures.py
```

Output lands in `fixtures-out/`. Run it twice; the two output directories
are byte-identical (`diff -rq` reports no differences). This was proven
locally before these files were copied into this directory.

## Independent verification

```
python3 verify_fixtures.py <fixtures-dir>
```

```
python3 verify_standing.py fixed <fixtures-dir>
python3 verify_standing.py live  <fixtures-dir> <ISO-8601 instant>
```

`verify_standing.py` is the companion check for the one property that is a
function of time rather than of file bytes: whether each badge's
`expires_at` covers the instant being checked. `fixed` mode reads the
timestamp already embedded in each fixture (its request's
`x-synthera-timestamp`, or its own `issued_at` where there is no request);
`live` mode takes any instant you supply, to simulate checking at the actual
moment of a live run. Both modes are expected to, and do, produce identical
PASS/FAIL results for every fixture throughout the validity window below.

`verify_fixtures.py` imports only `cryptography` and `rfc8785`, not
`vaid_mint` or `vaid_pop`, so it checks these fixtures against the published
VAID signing contract (RFC 8785 canonicalization, SHA-256, pure Ed25519 over
the digest) independently of the library that produced them. It recomputes
every badge's canonical signing bytes and verifies `kernel_signature`, and
recomputes every request's `RequestAuthPayload` and verifies
`x-synthera-signature`, now for four fixtures, not three: `valid_one_hop_delegation.json`'s
child-signed request joins `valid_single_hop.json`, `expired_badge.json`
and `revoked_before_action.json`. It also assembles each fixture's lineage
from the documents in this pack and checks it against
`revocation-list.json`, reporting `NotRevoked`, `Revoked`, or `Unavailable`
per the table below. The same four lineage checks were separately run
against the published `vaid_mint.revocation` module's own
`assemble_lineage` and `InMemoryRevocationList.check_lineage` and produced
identical results.

Last run (v4): 15 checks, all OK, 0 failures (`verify_fixtures.py`);
`verify_standing.py` all OK in `fixed` mode and in `live` mode at three
checkpoints across the window: window start (`2026-12-07T00:00:00Z`),
window middle (`2026-12-13T12:00:00Z`), and window end
(`2026-12-19T00:00:00Z`). See `REPORT-s983.md` for the full pasted output.

## Validity window (v4, unchanged from v3)

Positive-control badges (`valid_single_hop.json`, `valid_one_hop_delegation.json`)
are valid `2026-12-07T00:00:00Z` through `2026-12-19T00:00:00Z` inclusive,
covering the full `2026-12-07T00:00:00Z`–`2026-12-19T00:00:00Z` window a
live run needs (`is_expired` is a strict `now > expires_at`, so the badge
still stands at the instant equal to `expires_at`).

`expired_badge.json`'s badge still expired in 2020 and remains expired
throughout this window.

## Fixtures and expected results

| File | Case | Verification outcome | Authority assessment | Revocation status |
|---|---|---|---|---|
| `valid_single_hop.json` | Root agent VAID, no delegation, a validly signed request. The positive control. | PASS | VALID | NotRevoked |
| `valid_one_hop_delegation.json` | Root delegates one level (depth 1, the shipped default) to a sub-agent whose scope and capabilities are checked-narrower; the sub-agent's request now verifies, and the root is no longer an entry on `revocation-list.json`. | PASS | VALID | **NotRevoked** (v3: Revoked; see `CHANGES.md`) |
| `scope_widened_on_delegation.json` | An attempted delegation whose requested scope is not contained by the parent's. `mint_child` refuses before any key work; no child VAID is ever issued. | FAIL | NOT_AUTHORISED (`scope_widened`) | n/a, no child VAID exists |
| `expired_badge.json` | A validly signed root VAID presented long after its own `expires_at`. The request's own signature still verifies; only the badge's standing fails. | PASS (request) / fails standing | NOT_AUTHORISED (`expired`) | not checked by this pack |
| `revoked_before_action.json` | The VAID is revoked, then a request is signed with it. | PASS (request) | REVOKED | Revoked |
| `incomplete_chain.json` | A genuine one-hop delegation; the pack deliberately withholds the root document, so the child's lineage cannot be assembled. | FAIL | UNAVAILABLE (`incomplete_lineage`) | Unavailable |

## How a verifier consumes `revocation-list.json`

`revocation-list.json` is a minimal, non-normative artifact. Revocation is
explicitly outside the VAID conformance surface (`docs/spec/revocation.md`
R.1). It lists only `revoked_vaid_ids`. A verifier consumes it through the
`RevocationCheck` seam described in R.4:

1. **The verifier assembles the lineage first**, root first, leaf last,
   using only the VAID documents it has (R.4.1/R.4.2). A VAID's own
   `parent_vaid` gives one hop; every further hop needs a document for that
   parent. If any hop cannot be resolved, assembly is **Incomplete**, and
   that MUST NOT be collapsed into a one-element ("rootless") lineage.
2. **The check is handed the finished lineage**, never the resolver, and
   answers with exactly one of three states (R.4.3):
   - `NotRevoked`: the lineage assembled completely and nothing in it
     appears in `revoked_vaid_ids`.
   - `Revoked`: the lineage assembled completely and at least one id in
     it (root to leaf, inclusive) appears in `revoked_vaid_ids` (R.4.4,
     inheritance).
   - `Unavailable`: the lineage did not assemble completely, or the
     revocation store itself could not be consulted.
3. **Unavailable fails closed** (R.4.5). `incomplete_chain.json` resolves
   to `Unavailable` regardless of what `revocation-list.json` contains,
   because the check is never reached with a complete lineage to compare
   against it.

There is no published revocation source today. Per ADR-0001 and
`docs/spec/revocation.md` R.1 and R.2, revocation list format, distribution,
storage and check semantics are all outside the frozen conformance surface;
this pack's `revocation-list.json` is a local test fixture for exercising
the seam, not a conformant or normative wire format, and no two
implementations are required to agree on one today.

`revocation-list.json` is byte-identical to v3. Its second entry
(`80655723-6af5-5ff5-8b47-65e84d487ebe`) was `valid_one_hop_delegation`'s
root id in v1 to v3; it is kept, unused, rather than edited out: see
`CHANGES.md`.

## Fixed inputs (for reproduction)

- Kernel seed: `0x42` repeated 32 times, the published test-only seed for
  `vaid.example` (`docs/a2a/v1/vectors/generate_vectors.py:41` in
  `solara-associates/vaid`). Never use this seed, or `vaid.example`, for
  anything beyond interoperability testing.
- 9 holder seeds, declared in `generate_fixtures.py`, one per holder key
  across the 6 scenarios. Not published anywhere else. Also test-only.
- `tenant_id`: `interop-vectors-synthetic`.
- Kernel issuance TTL: `VAID_TTL_HOURS = 288`.
- All mint timestamps and request timestamps/nonces are fixed literals in
  `generate_fixtures.py`, not the wall clock; see the file for every
  value.

## SHA-256 of every fixture file (v4)

```
9367647a706429e460f695983787ffb1083083141bf10b51622bbc7bab462d76  expired_badge.json
146a7cf7fd8a8ec1eb4ff59b51315e378ee20a28c602dea8c2bf836c69f7844c  incomplete_chain.json
b02b38c7f358601d64d0dfecef99b8825a47872cc1864134e02fa80e8301fc6c  revoked_before_action.json
6f8058c18f7223aebe358c97d0178559b05656e1a95fe8f510e86909834a6e4d  scope_widened_on_delegation.json
1899161265d5e6a317a22363ad031046e617ba601663e51589e64d4ebeaba2f6  valid_one_hop_delegation.json
652583cc5ea0741698390e4c56babcd72d29e397ba2f5eb22b3f45819e535bf7  valid_single_hop.json
```

Four of six match v3 exactly (`expired_badge.json`, `incomplete_chain.json`,
`revoked_before_action.json`, `scope_widened_on_delegation.json`); only
`valid_one_hop_delegation.json` changed. `revocation-list.json` and
`KEYS.md` also match v3 exactly (not fixtures, not listed above; see
`MANIFEST.md`).
