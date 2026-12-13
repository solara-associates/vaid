# Spec gap: no field for an external identity binding

**Status:** proposal, not adopted - identical gap to `vaid-spiffe`'s, same
decision made the same way. See `python/vaid-spiffe/docs/SPEC-GAP.md` for
the full writeup; this file states only what differs for Entra.

## The decision (Allan, s1030)

Follow the open-standard bind-by-reference pattern `vaid-spiffe` uses, not
the substrate-only signed `external_identity` field SYNTHERA/ADR-0034 uses.
A Kore.ai/Entra buyer wants a portable, open-standard VAID - not one that
only cross-verifies against a closed, substrate-locked document.

## What this package does

Identical mechanism to `vaid-spiffe`: the Entra identity
(`tenant_id`/`oid`/`appid`) is carried **outside** the signed bytes, in
`EntraMintResult` (returned alongside the unmodified VAID) and in a second
audit event (`vaid_minted_with_external_identity`) written through the same
`AuditSink` the mint itself uses. A verifier holding only the VAID document
cannot recover or confirm the Entra binding; a party trusting the mint's
audit trail can.

If the proposal in `vaid-spiffe`'s `SPEC-GAP.md` (an optional, versioned,
standard external-identity field in the open VAID document) is ever adopted,
this package's inbound door would move to it without changing anything
about how the Entra OIDC token itself is verified - only where the resulting
identity reference is recorded.
