# Live Entra proof (not part of the package)

This directory is not shipped in the `vaid-entra` wheel or sdist. It exists
to prove both bind-by-reference doors in `vaid_entra` end to end against a
real Microsoft Entra ID tenant, instead of the in-process throwaway RSA
"tenant" `vaid_entra.conformance` generates. The package itself is
unchanged; this only supplies real inputs (a real Entra-issued token and
tenant JWKS, and a real Entra token-endpoint exchange) to the same public
functions the README documents - mirrors `vaid-spiffe/spire-proof/`'s
pattern for the same reason.

## Two legs, two very different setup costs

**Inbound** (`vaid_entra.mint.EntraMint`): needs only a real Entra tenant ID,
an App Registration (client ID + secret), and that tenant's public JWKS -
all reachable over the open network with no infrastructure to stand up.
**Built and runnable today** - see SETUP.md.

**Outbound** (`vaid_entra.exchange.exchange_for_entra`): needs a **publicly
reachable bridge issuer** - a running `vaid_jwt_bridge` service whose
`/.well-known/jwks.json` Entra's token endpoint can actually fetch over the
internet when validating the federated-credential client assertion. See
"What outbound needs" below for exactly what that is and why nothing in
this repository serves it today. The harness is fully built and will run
the moment one is reachable; until then it is skipped, not faked - run.sh
reports `outbound leg SKIPPED` rather than printing a pass for a leg that
did not call Entra at all.

See `RESULTS.md` for the dated record of each time this has actually been
run against a real tenant, redacted - not "this should work," a run that did.

## Running it

Requires Docker. From this directory, with the env vars SETUP.md names
exported:

```
./run.sh
```

Builds the proof image from this tree's `vaid-pop`/`vaid-mint`/
`vaid-jwt-bridge`/`vaid-entra` and runs `live_entra_proof.py` inside it.
Exit code 0 means every check that ran passed against the live tenant.

### What it checks (inbound, always runs)

1. A real Entra-issued token, verified against the tenant's real, live
   JWKS, mints a VAID that verifies under `vaid_mint` and carries the
   correct `tenant_id`/`oid`, bound by reference (never inside the signed
   VAID document - see `../docs/SPEC-GAP.md`).
2. The same real token, presented against the wrong `expected_tenant_id`,
   is refused and nothing is minted.
3. The same real token, checked against an instant long past its `exp`, is
   refused - expiry is enforced, not just declared.

### What it checks (outbound, opt-in - see "What outbound needs")

4. A verified VAID chain is exchanged for a genuine Entra access token via
   Workload Identity Federation - the full `vaid_jwt_bridge` chain-verify
   runs unmodified, and only on a full pass is anything sent to Entra's
   token endpoint.

## Which Entra token this proves against

`vaid_entra.entra_token.verify_entra_token` validates a generic Entra-issued
JWT's `iss`/`aud`/`exp`/`tid`/`oid`/`appid` claim shape - it does not require
a user-interactive ID token specifically. The lowest-setup way to get a real
token with that exact shape from a throwaway tenant is an **app-only access
token for the App Registration's own exposed API**, acquired via the OAuth2
client-credentials grant (`scope=api://{client-id}/.default`) - Entra's
app-only access tokens for one's own API carry `tid`/`oid`/`appid` the same
way a user-context ID token would. `run.sh` fetches one this way whenever
`ENTRA_ID_TOKEN` is not already set; set `ENTRA_ID_TOKEN` directly if you
already have a token from a different flow.

**This requires the App Registration's manifest to have
`accessTokenAcceptedVersion: 2`** (SETUP.md step 5). That endpoint issues a
v1.0-shaped token by default regardless of which flow or endpoint requests
it - `iss` `https://sts.windows.net/{tenant-id}/`, `aud` `api://{client-id}`
- which `verify_entra_token`'s v2.0 `expected_issuer` refuses (confirmed
live, session s1141: `Entra ID token did not verify: Invalid issuer`). The
manifest setting is the fix, not the verifier - `expected_issuer` staying
v2.0-only is this package's documented contract (see "Scope" above), not a
per-proof choice.

## Why a fixed identity (outbound leg only)

Entra federated-identity credentials match their `subject` field as an
**exact string** - there is no wildcard. `vaid_mint` assigns every root
VAID a fresh `uuid.uuid4()` `vaid_id` at mint time
(`vaid_mint/issuer.py::_build_and_sign`), so a root VAID minted fresh on
every proof run can never be pre-registered as a federated credential's
subject. The outbound leg therefore presents the **same** root VAID every
run: mint it once with

```
python live_entra_proof.py --mint-fixed-identity
```

which writes `fixed-proof-identity.json` (gitignored - not a secret, but
run-specific local state whose `vaid_id` the Entra registration now depends
on) and prints the exact `vaid_id` to register as the federated
credential's Subject identifier (see SETUP.md). Re-run this step, and
re-register the new subject, only if you deliberately want a different
proof identity or this one's TTL (180 days) has expired.

## What outbound needs

Workload Identity Federation validates the bridge's issued JWT the same way
any OIDC relying party validates an external token: by fetching that
issuer's discovery document and JWKS over HTTPS at the moment of the token
request. `vaid_jwt_bridge.service.build_app` (the `service` extra) already
serves exactly that shape - `GET /.well-known/jwks.json` and
`POST /token-exchange` - but nothing in this repository deploys it anywhere
public; a search of this tree and `~/solara/lz2026/stack-status.csv` found
no running instance. Two things must both be true before this leg can run
against a real tenant, neither of which this harness can self-serve:

1. **A publicly reachable `https://` deployment of `vaid_jwt_bridge`'s
   service** (e.g. a Cloud Run service, per this estate's usual pattern),
   configured with a stable signing key and `issuer` URL - this is new
   infrastructure, so stand it up deliberately (and report its cost), not
   as a side effect of running this proof.
2. **A federated identity credential on the App Registration**, naming
   that deployment's `issuer` URL and the fixed identity's `vaid_id` as the
   subject (SETUP.md has the exact fields).

Once both exist, set `BRIDGE_ISSUER_URL` (that deployment's issuer URL) and
`BRIDGE_SIGNING_KEY_PEM` (a PEM-encoded Ed25519 or P-256 private key - the
**same** key backing that deployment's own signer, read via
`vaid_jwt_bridge.keys.load_signer_from_env`, unchanged) and `./run.sh` runs
the outbound leg for real. Reference the key by its Secret Manager name
when documenting how it is supplied; this harness never reads or logs it.

## Scope

This proves the package's documented contract holds against a real Entra
tenant and (once reachable) a real WIF exchange. It adds no live Entra or
HTTP client to `vaid_entra` itself - the package's "JWKS is caller-supplied,
never fetched by this module" and "outbound wraps `vaid_jwt_bridge.exchange`
unmodified" scope statements are unchanged; this harness is the caller that
fetches from Entra and hands the bytes to the package, same as any real
integration would.
