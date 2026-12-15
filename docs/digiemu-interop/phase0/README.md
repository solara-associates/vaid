# VAID / DigiEmu interoperability — Phase 0 historical record

A joint interoperability spec and synthetic test vectors between
[VAID](https://github.com/solara-associates/vaid) (open-source agent
identity and delegation) and **DigiEmu** (execution evidence capture and
independent verification), credited to **Bruno Baumgartner** as DigiEmu's
reviewer on this draft. See [Attribution](#attribution) below for the
agreed credit line.

## Status: Phase 0 jointly concluded — this is a historical artefact

**The `DIGIEMU-VAID-INT-001-v0.1.md` spec and the vectors in this folder
are the historical Phase 0 record, not the current state of the
collaboration.** Per Bruno Baumgartner's confirmation: Phase 0 (the
synthetic, non-commercial walkthrough described below) was jointly
concluded by both sides, the collaboration has since progressed to a
v0.5.1 working baseline, and technical discussions between VAID and
DigiEmu have continued, including a meeting on 11 December 2026. The v0.1
spec and vectors in this folder predate that progress and are preserved
here unchanged as the record of where Phase 0 started and ended — they
are not a description of where the collaboration is today. This README
states only what Bruno Baumgartner's email confirmed; it does not
describe the content of v0.5.1 or of the later discussions, which are not
part of this package.

Everything in this folder below this point describes the **v0.1 draft as
it stood during Phase 0** — a draft prepared by the VAID side for Bruno
Baumgartner's review. The spec says this of itself:

> "Status: draft, Phase 0. Not published, not implemented, not a
> commitment by either party beyond this text."

And the vectors' own outcome vocabulary is explicitly unconfirmed:

> "`NOT_AUTHORISED` and every `reason` value below are proposed by
> Solara, to be agreed with DigiEmu — none of them is a VAID concept"

Two rounds of Bruno Baumgartner's review feedback are already reflected
in this draft (the two-dimension outcome split, and the
`NOT_AUTHORISED`/`reason` addition — see the spec's commit history for
exactly what each addressed), which is why he is credited as the
independent reviewing party here. Within this Phase 0 record specifically,
what had **not** happened yet: DigiEmu running these vectors against its
own evidence-capture system, or DigiEmu confirming any of the proposed
outcome values. See "VAID-generated vs. DigiEmu-independent results"
below for exactly what that means for the material in this folder.

**Later phases** (beyond the synthetic, non-commercial Phase 0 walkthrough
described in Section 1 of the spec) were explicitly out of scope for this
draft and had not been started **as of this historical v0.1 draft** — the
spec names four open uncertainty cases (`revocation-record-unavailable`,
`action-inside-recheck-window`, `clock-skew`, `revocation-ordering-unknown`)
that needed a decision from DigiEmu's side before they could even get a
vector built. The collaboration has since progressed to the v0.5.1 working
baseline described under "Status" above; whether or how those later-phase
questions have been addressed there is a matter for the current
collaboration, not something this historical record speaks to.

## What this is, and isn't

- **Is**: a technical interoperability draft, prepared by Solara/VAID,
  incorporating Bruno Baumgartner's review feedback, proposing how a
  VAID-issued delegated identity and its signed requests can bind to
  DigiEmu's execution evidence.
- **Isn't**: a production integration, a commercial commitment, a claim
  that DigiEmu's product does anything with VAID today, or a claim that
  DigiEmu has verified or confirmed these results. The spec is explicit
  on all of this in its own Section 1 ("Non-goals").

## VAID-generated vs. DigiEmu-independent results

**Every outcome value in this package — in the spec's Section 5/6 tables
and in each vector's `expected` block — is VAID-generated: computed by
running the real `vaid-mint`/`vaid-pop` library code and then labelled
with the `verification_outcome` / `authority_assessment` / `reason`
vocabulary that this spec *proposes* (see the repeated "proposed by
Solara, to be agreed with DigiEmu" language throughout). None of these
values have been independently reproduced by DigiEmu against its own
evidence-capture system; nothing in this folder is a DigiEmu-confirmed
result.**

**The revocation-ordering case specifically** (`revoked_before_action.json`
/ `revoked_after_action.json`): the vectors' own README already
distinguishes two things that are easy to conflate, and this record keeps
that distinction explicit:

- The **known synthetic scenario**: the generator deliberately constructs
  `revoked_after_action` so that, by construction, the action happened
  before the revocation was recorded. That ordering is known only because
  it is how the test vector was built — it is not something recovered
  from the evidence.
- **What an independent verifier can establish from the available
  evidence**: `InMemoryRevocationList::revoke` records no timestamp, so a
  verifier checking after the fact cannot distinguish
  `revoked_before_action` from `revoked_after_action` — both produce the
  identical `RevocationStatus::Revoked`. That is why the spec's proposed
  authority assessment for `revoked_after_action` is
  `INSUFFICIENT_EVIDENCE` / `revocation_order_unknown`, not `REVOKED`: the
  assessment reflects what the evidence alone can support, not the
  constructed scenario.

Both of these are still VAID-side analysis (the generator's construction,
and the spec's proposed labelling of what the evidence supports) — neither
is a DigiEmu-independent finding.

**The same precision applies to `revoked_before_action` too.** Both
reference verifiers' `revoke` method — Rust's `InMemoryRevocationList::revoke`
in `vaid-mint`, and Python's `InMemoryRevocationList.revoke` in
`vaid_mint.revocation` — are plain, timestamp-free set-inserts: the check
returns only a revocation status, never a time at which the revocation took
effect. Where an independent verifier has access only to that status, with
no independently established temporal ordering between the action and the
revocation, neither scenario can conclusively establish the authority status
at the time of action from the check alone — `revoked_before_action` and
`revoked_after_action` return the identical revoked status to a verifier
checking after the fact. The `REVOKED` label on `revoked_before_action`
reflects the synthetic scenario's known construction (the generator built
it with that ordering), not something an independent verifier recovers from
the revocation check by itself. This is an additive clarification only: the
expected values for both vectors remain unchanged as part of the historical
Phase 0 record, and neither outcome is, or is implied to be, a
DigiEmu-independent result — both stay VAID-generated, per the section
above.

The proposed outcome values and reason codes in this package remain the
historical Phase 0 record; any confirmation or revision of them is a matter
for the current (v0.5.1-and-later) collaboration, not for this package.

## Contents

- [`DIGIEMU-VAID-INT-001-v0.1.md`](DIGIEMU-VAID-INT-001-v0.1.md) — the
  joint spec draft: scope and non-goals, the synthetic delegation
  scenario, canonicalisation and signed-request binding (cited to exact
  file:line in `vaid-mint` 0.11.0), and the open questions for DigiEmu.
- [`emit_digiemu_interop_vectors.rs`](emit_digiemu_interop_vectors.rs) —
  the generator that produces the 8 vectors below by calling real
  `vaid-mint`/`vaid-pop` library code (no hand-written expected outputs).
- [`vectors/`](vectors/) — 8 synthetic vectors (`valid_single_hop`,
  `valid_one_hop_delegation`, `scope_widened_on_delegation`,
  `depth_exceeded`, `expired_badge`, `tampered_request`,
  `revoked_before_action`, `revoked_after_action`) and the vectors'
  own `README.md`, which documents the proposed four-value authority
  assessment and each case's proposed outcome. The revocation-ordering
  caveat applies to **both** `revoked_before_action` **and**
  `revoked_after_action`: VAID's reference revocation store records no
  timestamp on a revocation, so where no independent temporal evidence is
  available neither scenario can conclusively establish the authority
  status at the time of action from the revocation check alone. The
  expected values are unchanged: `revoked_after_action` carries
  `INSUFFICIENT_EVIDENCE` / `revocation_order_unknown`, and
  `revoked_before_action` carries `REVOKED`, which reflects the synthetic
  scenario's known construction rather than anything an independent
  verifier recovers from the check. This is a real gap in VAID's reference
  revocation store, not a DigiEmu limitation.
- `LICENSE` — Apache-2.0, matching the VAID repository. This licence
  covers only the agreed interoperability artefacts in this folder (the
  spec document and the synthetic vectors) as and when they are
  published. It does not extend to, and grants no rights over, either
  party's underlying proprietary implementation or independent
  verification methodology: not VAID's non-public implementation details,
  and not DigiEmu's execution-evidence capture or independent
  verification methodology, which remain Bruno Baumgartner's and
  DigiEmu's to license (or not) separately. See Section 8 of the spec for
  the same point stated against the spec document itself.

All identity namespaces used are synthetic and reserved
(`trust_domain: vaid.example`, RFC 2606; `tenant_id:
digiemu-phase0-synthetic`); no production data, credentials, or traffic
of either party's appears anywhere in this folder.

## Attribution

Agreed credit line for DigiEmu's side of this work:

> Bruno Baumgartner, Baumgartner Digital Infrastructure, DigiEmu
> Verification Framework, https://baumgartner.systems (DigiEmu is the
> technical framework for the independent verification).

VAID's side is credited to Solara Associates Ltd throughout this record.
Both parties' contributions are described above and in the spec on equal
footing: VAID as the agent identity and delegation standard, DigiEmu
(Baumgartner Digital Infrastructure's verification framework) as the
execution evidence capture and independent verification side.

## Links

- The VAID standard: [github.com/solara-associates/vaid](https://github.com/solara-associates/vaid)
- DigiEmu / Baumgartner Digital Infrastructure: https://baumgartner.systems
