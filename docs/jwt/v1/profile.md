# VAID-to-JWT Token Bridge Profile v1

**Status: implemented, published as vaid-jwt-bridge 0.3.0 (PyPI).**

Defines a **token bridge**: a service that verifies a full VAID delegation chain
and, only if verification fully passes, issues a short-lived standard JWT that a
gateway can verify against a published JWKS using ordinary JWT libraries — no VAID
code in the gateway's request path. This is not "VAID as a JWT end to end"; a
gateway holding one of these JWTs trusts the bridge's verification, not any
individual hop in the original chain.

Builds only on primitives already defined by the Python `vaid_mint` package
(`vaid_mint.chain`, `vaid_mint.revocation`, `vaid_mint.document`,
`vaid_mint.verify`) and by the IETF specifications referenced below. Introduces
no change to the VAID document format, the mint, or `vaid_mint` itself.

---

## 0. Normative references

- **RFC 8693** — OAuth 2.0 Token Exchange. Defines the `act` (actor) claim, its
  nesting rule, the token-exchange grant request/response shape, and the
  `urn:ietf:params:oauth:token-type:*` namespace.
- **RFC 7519** — JSON Web Token (JWT).
- **RFC 7515** — JSON Web Signature (JWS).
- **RFC 7517** — JSON Web Key (JWK) and JWK Set.
- **RFC 7638** — JSON Web Key (JWK) Thumbprint. Used here for `kid` derivation
  and for the `cnf.jkt` confirmation value (§10).
- **RFC 7800** — Proof-of-Possession Key Semantics for JWTs. Defines the `cnf`
  claim and its `jkt` member (§3.5).
- **RFC 8037** — EdDSA and Ed25519 for JOSE (`alg: EdDSA`, `kty: OKP`,
  `crv: Ed25519`).
- **RFC 7518 §3.4 / §6.2.1** — ECDSA with P-256 (`alg: ES256`, `kty: EC`,
  `crv: P-256`).

---

## 1. Input

An exchange request supplies, conceptually (the wire shape is §6):

- **leaf** — one signed VAID document, the identity being exchanged.
- **chain** — the leaf's presented ancestor documents, detached-chain-presentation
  style (`vaid_mint.chain.PresentedBundle`): zero or more documents, not including
  the leaf, sufficient to resolve the leaf's ancestry back to a root.
- a **`RevocationCheck`** (`vaid_mint.revocation.RevocationCheck`) — required
  configuration. There is no default and no fail-open behavior; a bridge
  deployment that has not wired a revocation backend cannot issue anything.
- **trusted issuer config** — the set of kernel public keys this bridge
  deployment accepts, keyed by `kernel_key_thumbprint`, **each bound to the one
  trust domain that key is trusted for**. A document signed by a key not in this
  set is untrusted, full stop; so is a document signed by a key in this set while
  claiming a `trust_domain` other than the one that key is bound to. A key is
  trusted for the domain it is paired with, never for a domain a document
  asserts. This is the bridge's trust anchor and MUST NOT be populated from
  anything the presenter controls.

  A resolver that answers only "which key is this thumbprint" and cannot answer
  "which domain is that key trusted for" is NOT sufficient, and a conforming
  implementation MUST refuse one rather than skip the binding check for it:
  skipping it would leave every document's claimed `trust_domain` unchecked for
  that key. `vaid_mint.chain.KernelKeyMap` and `SingleKernelKey` are both such
  resolvers; `vaid_jwt_bridge.TrustedIssuers` is the conforming shape, and takes
  the VAID A2A extension's `trustedIssuers` entries (`docs/a2a/v1/extension.md`
  section 2.1) including its strict-unpadded-base64url-to-32-bytes rule for
  `kernelPublicKey`.
- a **requested audience** — the intended `aud` of the issued JWT. Required; see
  §3.

## 2. Verification (fail closed)

The bridge performs exactly the chain-verification procedure already specified for
a VAID presentation, reusing `vaid_mint` primitives without modification:

1. **Leaf trust-domain binding, then leaf authenticity** — first, the leaf's
   claimed `trust_domain` MUST equal the trust domain its `kernel_key_thumbprint`
   is bound to in the trusted issuer config (never the other way round, since a
   key is trusted for the domain the config pairs it with, not for any domain a
   document cares to claim). A thumbprint resolving to no entry, or to an entry
   bound to a different domain, denies the exchange as `issuer_mismatch`. Only
   once that binding holds is the leaf's signature checked, against the key that
   same thumbprint resolved to; a failing signature denies as `inauthentic`.

   The binding is checked before the signature so an unrecognised or misbound
   issuer stays distinguishable from a recognised, correctly-bound issuer whose
   signature does not verify. This step is scoped to the leaf alone: it MUST
   reach its own verdict without being affected by any defect in a document
   considered under step 3.
2. **Leaf expiry** — the leaf's own `expires_at` has not passed
   (`vaid_mint.document.is_expired_at`).

   **2a. Every presented `scope_boundary` is readable** — since `sig_version` 4 a
   boundary entry is a typed `{kind, value}` object (ADR-0009,
   `docs/spec/scope.md` S.7-S.10). An entry whose `kind` the bridge does not
   recognise denies the exchange as `unknown_scope_kind`, over the leaf and every
   presented document (`vaid_mint.document.boundary_is_evaluable`). One
   unreadable entry refuses the **whole** boundary, even when another entry in it
   would have matched, because an unrecognised kind can only ever NARROW the
   authority granted.

   This denial matters more here than in a verifier that authorises one request.
   The bridge authorises no specific resource, so there is no later containment
   check to fail closed, and §5's `vaid` claim copies `scope_boundary` verbatim
   into the issued token. Without this step the bridge would mint a signed,
   audience-scoped JWT asserting a boundary it could not evaluate and hand it to
   a relying party even less likely to recognise the kind, laundering a narrowing
   constraint through a token that looks fully verified. The position mirrors
   `vaid_mint.verify.verify_vaid_standing` (after authenticity, after expiry,
   before revocation).
3. **Presented documents' trust-domain binding, then chain integrity and
   attenuation to a trusted root** — for each document presented in the chain,
   its own binding is checked first, by the same rule as step 1 and denying with
   the same `issuer_mismatch`. A document whose thumbprint resolves to no trusted
   key has no bound domain to compare against and is left to the chain
   verification below, which refuses it on its own terms. Only then does
   `vaid_mint.chain.verify_chain_at` run over the leaf and the presented bundle:
   every presented document authentic, the chain assembles completely to a root
   with no gap or cycle, and authority (scope, capability, tenant, expiry)
   contained at every hop. Anything other than `ChainVerification.ATTENUATED`
   denies the exchange.

   **The order is deterministic, and this is why it matters in practice.** Step 1
   runs to a final verdict on the leaf alone before step 3 examines any presented
   document. A leaf whose own signature does not verify denies `inauthentic`
   regardless of what else is presented, including a document that is
   independently misbound to the wrong trust domain. Two implementations given
   the same bad-leaf-signature-plus-misbound-document input MUST both deny
   `inauthentic`, not one `inauthentic` and the other `issuer_mismatch`.
4. **Per-hop consent and parent binding** — enforced inside `verify_chain_at`
   itself, and a **different** check from steps 1 and 3: a hop that crosses a
   `kernel_key_thumbprint` requires a current, authentic consent attestation
   naming that exact `(parent, child)` pair and trust domain (`vaid_mint.chain`,
   cross-key hop handling), and a same-key hop binds tenant and trust domain
   directly from the parent document. Both relate documents to **each other**.
   Neither compares a document's claimed `trust_domain` against the domain the
   bridge's own trusted issuer config binds to the key that signed it, which is
   what steps 1 and 3 do. A conforming implementation MUST NOT read this step as
   satisfying them.
5. **Revocation of every link** — the full lineage is assembled
   (`vaid_mint.revocation.assemble_lineage`) and checked via the configured
   `RevocationCheck.check_lineage`. `REVOKED` denies. `UNAVAILABLE` **denies** —
   this bridge profile never treats "could not determine" as "not revoked."

**Any failure at any step issues nothing.** There is no partial or degraded JWT.
The exchange is atomic: a full pass is required before step 3 of §3 runs, and the
bridge performs no caching of a verification result across exchanges — each
exchange re-verifies and re-checks revocation from scratch (see §7).

## 3. Output JWT claims

On a full pass, the bridge issues a JWT with:

| Claim | Value |
| :- | :- |
| `iss` | the bridge's own issuer identifier (deployment config, stable per bridge instance) |
| `aud` | **required** — exactly the audience requested of this exchange (§1); the bridge does not invent or widen it |
| `iat` | time of issuance |
| `exp` | `min(iat + default_ttl, leaf.expires_at)` — see §3.1 |
| `jti` | a fresh random identifier (UUIDv4), unique per issued token |
| `sub` | see §4 |
| `act` | see §4; **omitted** when the leaf has no parent (no delegation occurred) |
| `cnf` | see §10 — **always present**; makes the token sender-constrained |
| `vaid` | see §5 |

### 3.1 `exp` — short-lived, and never past the leaf

The default lifetime is **5 minutes**. A deployment MAY configure a shorter
default; it MUST NOT configure one that could exceed the leaf's remaining life.
Formally:

```
exp = min(iat + configured_ttl_seconds, parse(leaf.expires_at))
```

This is a hard ceiling, not a target: a leaf with less than `configured_ttl_seconds`
remaining gets a JWT that expires exactly when the leaf does, never later. A
gateway honoring `exp` therefore never accepts the bridge's word for an identity
past the point the leaf itself would have lapsed.

## 4. `sub` and `act` — RFC 8693 mapping

RFC 8693 §4.1 fixes the nesting direction unambiguously: *"The outermost `act`
claim represents the current actor while nested `act` claims represent prior
actors. The least recent actor is the most deeply nested."* In the RFC's own
example, the top-level `sub` is the original subject (the user), the outermost
`act.sub` is the current actor, and each further nesting level steps back toward
the earliest actor in the chain.

A verified VAID chain is produced by `vaid_mint.chain`/`vaid_mint.revocation` as an
ordered list, **root first, leaf last** (`assemble_lineage`,
`verify_chain_at`'s `chain_docs`). Call this `chain = [root, h1, h2, ..., leaf]`
(`h1` is the root's immediate child; `leaf` is the presented identity). This
list maps onto RFC 8693 with **no ambiguity**, because the RFC's "current actor"
is by construction the most recently delegated identity, and a VAID chain's most
recently delegated identity is, by construction, the leaf:

- **`sub`** = `chain[0].vaid_id` — the root of the delegation chain. This is the
  party RFC 8693's example calls "the user": the original authority all
  subsequent delegation derives from.
- **`act`** = built from `chain[1:]` (every hop after the root, oldest first),
  nested from the oldest (`h1`, innermost) out to the leaf (outermost):

  ```
  node = { "sub": h1.vaid_id }
  for hop in chain[2:]:               # h2, h3, ..., leaf, oldest to newest
      node = { "sub": hop.vaid_id, "act": node }
  act = node
  ```

  so for a 4-node chain `[root, h1, h2, leaf]`:

  ```json
  {
    "sub": "<root.vaid_id>",
    "act": {
      "sub": "<leaf.vaid_id>",
      "act": {
        "sub": "<h2.vaid_id>",
        "act": { "sub": "<h1.vaid_id>" }
      }
    }
  }
  ```

  Each `act` level identifies a hop by its `vaid_id`; no other VAID fields are
  placed in `act` nodes (field detail belongs in the `vaid` claim, §5, which
  describes only the leaf — a verifier that needs ancestor detail re-fetches and
  re-verifies the original chain via `chain_sha256`, §5).

**Degenerate cases**, handled by the same construction with no special-casing of
RFC 8693 itself:

- `chain` has exactly one element (the leaf is its own root — `parent_vaid` is
  absent): no delegation occurred. `sub = leaf.vaid_id`, and **no `act` claim is
  emitted**. Per RFC 8693 §4.1, `act` exists to express that delegation occurred;
  it is not emitted when it did not.
- `chain` has exactly two elements (`[root, leaf]`, i.e. the leaf's own parent is
  the root): `sub = root.vaid_id`, `act = { "sub": leaf.vaid_id }` — one level,
  no nested `act.act`. The leaf is simultaneously the only actor and the current
  one.

This mapping is total over every chain `verify_chain_at` can return `ATTENUATED`
for, and was checked against the RFC's example by substitution before being
adopted — it does not require interpreting an ambiguous case, so this profile
does **not** invoke the halt condition for an unmappable chain.

## 5. The `vaid` claim

A single object describing the **leaf** (the identity actually being exchanged),
carrying at minimum:

| Field | Source |
| :- | :- |
| `vaid_id` | `leaf.vaid_id` |
| `trust_domain` | `leaf.trust_domain` |
| `scope_boundary` | `leaf.scope_boundary` |
| `capability_set` | `leaf.capability_set` |
| `chain_sha256` | see below |

`chain_sha256` is the lowercase hex SHA-256 digest of the RFC 8785 (JCS) canonical
JSON encoding of the full verified chain, root first leaf last, **exactly as
presented and verified** (`[root, h1, ..., leaf]`, the same list structure
`verify_chain_at` built internally) — i.e. `sha256(JCS([root, h1, ..., leaf]))`.
Because JCS canonicalization is deterministic and the documents are the originals
(no field stripped or reordered beforehand), an auditor holding the same chain can
recompute this digest independently and confirm the bridge verified *these exact
documents* and not some other presentation claiming the same `sub`/`act` values.

## 6. The token-exchange wire protocol

RFC 8693, carried over HTTP POST with `application/x-www-form-urlencoded`
(§2.1):

```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<the leaf VAID document plus its chain, see encoding below>
subject_token_type=urn:vaid:params:oauth:token-exchange:token-type:vaid-chain-v1
requested_token_type=urn:ietf:params:oauth:token-type:jwt
audience=<the requested aud>
```

- **`subject_token_type`** — `urn:vaid:params:oauth:token-exchange:token-type:vaid-chain-v1`.
  This is a profile-defined URI under a VAID-specific namespace, not an
  IETF-registered one; RFC 8693 §3 explicitly permits token types beyond the
  `urn:ietf:params:oauth:token-type:*` set it defines ("Other URIs MAY be used to
  indicate other token types"). It names *this exact wire encoding* (next bullet)
  so a future `-v2` can change the encoding without colliding with v1 callers.
- **`subject_token` encoding** — a JSON object `{"leaf": <VAID document>, "chain":
  [<VAID document>, ...]}`, url-form-encoded as the parameter value. `chain` is
  the detached ancestor presentation of §1 (not including the leaf), in any
  order — `vaid_mint.chain.PresentedBundle` resolves it by `vaid_id`, not by
  position.
- **`audience`** is required by this profile (RFC 8693 lists it as OPTIONAL in
  general; §1 above makes it mandatory here, because an issued JWT's `aud` must
  never be left to a bridge default).
- **`requested_token_type`**, if present, MUST be
  `urn:ietf:params:oauth:token-type:jwt`; any other value is a denial (this
  profile issues only JWTs).

On success, the response is RFC 8693 §2.2 shape:

```json
{
  "access_token": "<the signed JWT, compact serialization>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "token_type": "N_A",
  "expires_in": <seconds until exp>
}
```

`token_type` is `N_A` (RFC 8693 §2.2.1): the issued JWT is not a bearer OAuth
access token meant to be presented to *this* bridge; it is a credential a
gateway verifies directly against the JWKS (§8), so no token-type-specific usage
instruction applies.

On denial, the bridge returns an RFC 6749 §5.2-shaped `invalid_grant` error body
with no token fields. §7 enumerates the denial reasons; none of them produce a
partially-populated response.

## 7. Security notes

- **The gateway trusts the bridge, not every hop.** A gateway verifying the
  issued JWT's signature against the JWKS is relying entirely on the bridge
  having performed §2 correctly at issuance time. The bridge is a trust
  boundary, not a transparent relay — it must be operated with the same care as
  any token issuer.
- **The token is sender-constrained, and the bullets below are no longer the
  whole story.** Every issued token carries `cnf.jkt` (§10), binding it to the
  leaf VAID's own key. The lifetime controls below still apply and still
  matter, but they bound the window rather than closing it; `cnf` is what
  stops the token being a bearer credential — **provided the verifier demands
  the proof.** A gateway that reads `cnf` and does not challenge the holder
  gains nothing from it.
- **Keep `exp` short.** §3.1 fixes a 5-minute default specifically so that a
  compromised or misused JWT has a short window, and so that the bridge's
  per-exchange revocation check (next bullet) stays meaningfully fresh relative
  to the token's own lifetime.
- **The bridge must re-check revocation on every exchange.** §2 step 5 is not a
  one-time gate; it runs for every `exchange()` call, including a second
  exchange for the same leaf moments after the first. There is no
  cross-exchange cache of "this chain was fine last time."
- **Never cache an issued JWT beyond its `exp`.** The bridge issues; it does not
  store, index, or re-serve a previously-issued token. A caller needing a fresh
  token after expiry must present the chain again and pass §2 again — a revoked
  link between the two exchanges is caught the second time specifically because
  there is no cache to shield it.
- **`act` is informational only**, per RFC 8693 §4.1: a gateway or downstream
  consumer MUST base authorization decisions on the token's top-level claims
  (`sub`, `vaid`, `aud`, `exp`) and MUST NOT treat a nested `act` entry as
  granting independent authority. `act` exists for audit and traceability, not
  as a second credential.
- **`chain_sha256` is an audit aid, not a secrecy boundary.** It lets a party
  that already holds (or can re-fetch) the original chain confirm what the
  bridge verified; it reveals nothing to a party that does not already have the
  chain.

## 8. JWKS

Served at a stable path, `GET /.well-known/jwks.json`, `Content-Type:
application/json`, body an RFC 7517 JWK Set: `{"keys": [...]}`.

- **Key types.** Both EdDSA (RFC 8037: `kty: OKP`, `crv: Ed25519`, `alg: EdDSA`)
  and ES256 (RFC 7518: `kty: EC`, `crv: P-256`, `alg: ES256`) are supported,
  selectable per deployment (bridge config, not per-request). A deployment MAY
  configure more than one key (e.g. during a rotation); every configured key's
  **public** half is published here, each with its own `alg` matching its key
  type — the JWKS never mixes an `alg` with a mismatched `kty`/`crv`.
- **`kid` derivation.** RFC 7638 JWK Thumbprint: SHA-256 over the canonical JWK
  member set for the key's type (`crv`, `kty`, `x` for OKP; `crv`, `kty`, `x`,
  `y` for EC), base64url-encoded without padding. This is the standard
  IETF thumbprint, chosen deliberately over this repository's VAID-specific
  `kernel_key_thumbprint` (`vaid_mint.issuer_identity`) — the two serve
  different consumers (a VAID-aware verifier vs. an arbitrary JWT/JWKS client)
  and this profile's `kid` must be computable by a client that has never heard
  of VAID.
- **`use`** is `"sig"` on every published key; this bridge publishes no
  encryption keys.
- Every issued JWT's header `kid` matches exactly one key published in the
  JWKS at the moment of issuance.

## 9. Halt condition check (informational)

This profile was written against the explicit instruction to halt if a VAID
chain could not be mapped to RFC 8693 `act` claims unambiguously. §4 gives a
total, order-preserving construction directly from the chain structure
`vaid_mint.chain` already produces, with no case requiring a judgment call. The
halt condition was evaluated and does not apply.

---

## 10. `cnf` — the token is sender-constrained (RFC 7800)

**Status: normative. Every issued token carries it.**

> **Why this section is numbered 10 and not inserted next to §3.** Renumbering
> §5–§9 would silently invalidate every `§n` reference in this document, in
> `gateways.md`, and in anything downstream that cites them. The section order
> is not the reading order.

### 10.1 The claim

```json
"cnf": { "jkt": "<base64url RFC 7638 thumbprint of the leaf VAID's public key>" }
```

`jkt` is the **bare** thumbprint, per RFC 7800 §3.5 — *not* the RFC 9278 URI
form that `kernel_key_thumbprint` carries inside a VAID document. The two
differ only by a prefix, which is exactly why the wrong one is easy to emit and
produces a `cnf` no RFC 7800 verifier matches, with nothing naming the cause.

The thumbprint is computed over the three required OKP members `crv`, `kty`,
`x` (RFC 8037 §2), canonicalized per RFC 7638. Implementations SHOULD compute
it with the RFC 8785 (JCS) implementation they already have rather than adding
a JOSE dependency: JCS sorts keys by UTF-16 code unit and `crv` < `kty` < `x`,
so the output is byte-identical, and member selection is the part of RFC 7638
that is actually easy to get wrong.

Correctness MUST be pinned against the published **RFC 8037 Appendix A.3**
thumbprint vector, not only against other implementations of this profile.

### 10.2 Which key — and the failure that looks like success

The confirmation key is the **leaf VAID's own `public_key_der`**: the holder's
BYO key, registered at mint against a `MintPopPayload` proof of possession
(`docs/spec/encoding.md` §E.4). By the time §2 has passed, the bridge has
verified that key authentic, kernel-signed and in-chain, so this introduces
**no new request parameter, no new trust anchor, and no new
presenter-controlled input**.

> **It MUST NOT be `kernel_key_thumbprint`.** That field is on every VAID
> document, sits next to the key you want, and is the *issuer's* signing key. A
> `cnf.jkt` naming it is satisfied by **every agent in the trust domain at
> once** — not bound at all, while looking bound, and green in any test that
> only asserts `cnf` is present.

> **The encodings differ, deliberately.** `public_key_der` is a JSON **array of
> integers 0–255** — the name is historical and does not mean DER
> (`encoding.md` §E.4) — while an RFC 7638 JWK's key material is **base64url**
> (§E.16, which flags the asymmetry as "easy to trip on"). That conversion is
> where this fails silently: the result is a well-formed thumbprint over the
> wrong bytes, presenting as a `cnf` mismatch with no diagnostic.

The governing discipline is the one `headless-edge/src/identity.rs` states: the
thumbprint is **computed from the key presented and verified, never accepted as
an assertion about it**. *"'Verified' must not come to mean 'verified under
some key we hold'."*

### 10.3 What this changes, and what it does not

Before `cnf`, every mitigation in §7 was a **lifetime** control — a 5-minute
default TTL, `exp` bounded by the leaf, revocation re-checked per exchange,
nothing cached or re-served. Each bounds the window in which a stolen token is
useful. **None of them binds the token to a holder**, and that window is
exactly the window in which revocation does not apply: the per-exchange check
is strict *at issuance* and says nothing about minute four.

`cnf.jkt` is the only one of these that answers the objection rather than
shortening it.

It does **not**, on its own, make the token unusable by a thief. `cnf` is a
declaration *by the issuer* about which key the presenter must prove; it takes
a **verifier that demands that proof** to have any effect. A gateway that reads
`cnf` and does not challenge the holder is in exactly the position it was in
before. See `gateways.md`.

`token_type: N_A` remains correct per RFC 8693 §2.2.1 and is **not** a
statement about whether the credential is bearer; §10 is.

### 10.4 Not adopted: RFC 9449 DPoP

DPoP is the obvious way to spend a `cnf.jkt`, and it is declined here on one
decisive ground: **a DPoP proof does not cover the request body.** Where this
profile's tokens front a decision endpoint, the body *is* the action being
authorized, and a proof that leaves what was asked uncovered is not a proof of
the request. `htu` also excludes the query string.

Adopting `cnf` commits this profile to **no part of DPoP**. RFC 7800 defines
the claim; RFC 9449 is merely one consumer of it.

Where a per-request proof is wanted, the recommended pairing is **RFC 9421 HTTP
Message Signatures** with the token's hash as a covered component — one proof
covering body *and* token, under the signing scheme `vaid-pop` 0.3.0 already
implements.
