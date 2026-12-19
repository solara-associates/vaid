# Entra tenant setup (the one manual part)

Everything below is a one-time admin action in a **free, throwaway** Entra
tenant - do this once, then `./run.sh` runs on the resulting values with no
further manual steps. Nothing here touches Solara's own production tenant
or any pilot buyer's tenant; use a disposable test tenant (a Microsoft 365
developer-program tenant, or a plain Azure free-trial tenant, both free).

## 1. Create the tenant (skip if you already have a throwaway one)

Azure Portal -> **Microsoft Entra ID** -> **Overview**. If you don't have a
tenant yet: Azure Portal -> **Create a resource** -> **Microsoft Entra ID**
-> **Create new tenant** -> type "Microsoft Entra ID (formerly Azure Active
Directory)" -> give it any name (e.g. `vaid-entra-proof`).

Note the **Tenant ID** (a GUID, shown on the Overview page) -> this is
`ENTRA_TENANT_ID`.

## 2. Create an App Registration

Microsoft Entra ID -> **App registrations** -> **New registration**.

- Name: `vaid-entra-proof` (any name).
- Supported account types: **Accounts in this organizational directory
  only (Single tenant)** - this package is single-tenant only by design
  (see the package README's "Scope"); a multi-tenant registration here
  would not match what it validates.
- Redirect URI: leave blank - this flow never redirects anywhere.

After creation, note the **Application (client) ID** on the Overview page
-> this is `ENTRA_CLIENT_ID`. The **Directory (tenant) ID** shown there
should match step 1's `ENTRA_TENANT_ID`.

## 3. Create a client secret

App registration -> **Certificates & secrets** -> **Client secrets** ->
**New client secret** -> any description, any expiry. Copy the secret
**Value** immediately (it is shown once) -> this is `ENTRA_CLIENT_SECRET`.

## 4. Expose an API (lets the app request a token for itself)

App registration -> **Expose an API** -> **Add** next to "Application ID
URI" -> accept the default (`api://{client-id}`) -> **Save**.

No app roles or scopes need to be added beneath it - requesting
`api://{client-id}/.default` with no delegated roles configured is enough
to get a real, correctly-shaped app-only access token back; that default is
exactly what `run.sh` requests unless `ENTRA_TOKEN_SCOPE` overrides it.

## 5. Set the app to issue v2.0 access tokens (required - do not skip)

`vaid_entra.entra_token` validates the **v2.0** issuer form
(`https://login.microsoftonline.com/{tenant-id}/v2.0` - see the package
README's "Scope" and `entra_token.py`'s own docstring; this is this
package's documented, deliberate contract, not something to change per
tenant). Without this step, Entra's `/oauth2/v2.0/token` endpoint still
issues a **v1.0-shaped** app-only token for a client-credentials request
against your own exposed API - same endpoint, different token: `iss`
`https://sts.windows.net/{tenant-id}/` and `aud` `api://{client-id}` - and
the inbound leg fails closed with `Entra ID token did not verify: Invalid
issuer` (confirmed live, session s1141). The access-token *version* is
controlled by the app's own manifest, not by which token endpoint you call.

App registration -> **Manifest** -> find `"accessTokenAcceptedVersion"` ->
change its value from `null` to `2` -> **Save**.

This is the one Entra-side setting this proof depends on beyond the
defaults; every other step above already produces what the harness expects.
With it set, the same client-credentials request instead returns a real
v2.0 token: `iss` `https://login.microsoftonline.com/{tenant-id}/v2.0` and
`aud` the bare client ID (v2.0 tokens drop the `api://` prefix from `aud`,
even though the Application ID URI itself still has it) - both match what
`live_entra_proof.py` already checks for, unchanged.

## 6. Env vars the inbound leg reads

| Variable | Value |
| --- | --- |
| `ENTRA_TENANT_ID` | step 1's Tenant ID |
| `ENTRA_CLIENT_ID` | step 2's Application (client) ID |
| `ENTRA_CLIENT_SECRET` | step 3's secret value |

(Or, instead of the last one, set `ENTRA_ID_TOKEN` directly if you already
have a real token from a different flow - see README.md "Which Entra token
this proves against".)

That's it for inbound - `./run.sh` runs the rest.

---

## Outbound (only once a public bridge issuer exists - see README.md "What
## outbound needs")

## 7. Mint the fixed proof identity

From this directory:

```
python live_entra_proof.py --mint-fixed-identity
```

(or `pip install` this package's dependencies into a venv first - see the
package's own README "Conformance" section for the same install shape).
It prints a `vaid_id` - copy it exactly.

## 8. Add a federated identity credential

App registration -> **Certificates & secrets** -> **Federated credentials**
-> **Add credential** -> scenario **Other issuer**.

| Field | Value |
| --- | --- |
| Issuer | the public bridge deployment's `https://` issuer URL |
| Subject identifier | the exact `vaid_id` step 7 printed |
| Name | any name, e.g. `vaid-entra-proof-outbound` |
| Audience | leave the default (`api://AzureADTokenExchange`) |

## 9. Env vars the outbound leg additionally reads

| Variable | Value |
| --- | --- |
| `BRIDGE_ISSUER_URL` | the same issuer URL registered in step 8 |
| `BRIDGE_SIGNING_KEY_PEM` | the bridge deployment's own signing key, PEM-encoded (the same key its `/.well-known/jwks.json` serves the public half of) |

Reference `BRIDGE_SIGNING_KEY_PEM`'s value by its Secret Manager name when
writing down how it reaches this harness - never paste the key itself into
a command, a script, or this file.

With all of steps 1-9 done, `./run.sh` runs both legs.
