# Live proof results

Durable record of each time `./run.sh` has actually been run against a real
Entra tenant - not shipped in the wheel, same spirit as
`vaid-spiffe/spire-proof/` keeping its own proof framed as a run against a
real SPIRE deployment rather than only as code that should work.

Identifiers (tenant ID, object ID, application ID) are **redacted** below:
this repository is public, and the proof's value is "a real Entra tenant
accepted and this package correctly minted/refused," not which specific
tenant. Allan holds the unredacted run output and the throwaway tenant it
came from.

## 2026-12-19 — inbound leg, PASS

Real single-tenant Entra App Registration, throwaway tenant, manifest
`accessTokenAcceptedVersion: 2` (see SETUP.md step 5 - without it this same
run fails closed with `Invalid issuer`, as it did earlier the same day; see
git history for that fix). Outbound leg correctly skipped - no publicly
reachable bridge issuer exists yet (see README.md "What outbound needs").

```
real Entra token verified: tenant=<redacted> oid=<redacted> appid=<redacted>
minted VAID: <redacted>
outbound leg SKIPPED: BRIDGE_ISSUER_URL not set - no publicly reachable bridge issuer configured. See README.md "What outbound needs".

LIVE ENTRA PROOF: PASS - 3 check(s)
 - a real Entra ID token (<redacted>) minted a VAID (<redacted>) that verifies under vaid_mint and carries the correct tenant/oid, bound by reference
 - the same real Entra ID token, presented against the wrong expected_tenant_id, is refused
 - the same real Entra ID token, checked long past its expiry, is refused (expiry is enforced)
```

Three checks, matching exactly what `live_entra_proof.py::run_inbound_checks`
asserts (mint+verify, wrong-tenant refused, expiry enforced) - see
`README.md` "What it checks (inbound, always runs)".

## Outbound leg

Not yet run against a real Entra token endpoint - still blocked on a
publicly reachable `vaid_jwt_bridge` deployment (README.md "What outbound
needs"). Record its own dated entry here once it runs for real; until then
its harness is proven only by the offline repro in this package's own PR
history, not by a live Entra exchange.
