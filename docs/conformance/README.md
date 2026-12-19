# VAID conformance vectors

Shared, deterministic VAID conformance vectors for exercising an independent
verifier end to end: badge signature verification, delegation/attenuation
checks, standing (expiry), and the `RevocationCheck` seam (see
[`docs/spec/revocation.md`](../spec/revocation.md) and
[ADR-0001](../adr/0001-revocation-outside-conformance-surface.md)).

Each version lives in its own directory, `v<N>/`, and is never edited after
publication; a fix ships as the next version. The current canonical version
is **v4**, at [`v4/`](v4/). See [`v4/README.md`](v4/README.md) for the full
fixture table, expected results, and regeneration/verification commands, and
[`v4/CHANGES.md`](v4/CHANGES.md) for what changed from v3 (a fixture defect,
not a format change: v3's `valid_one_hop_delegation` fixture used a root
badge that was itself on the shared revocation list, so it could never
demonstrate a clean positive-control delegation once revocation was
applied).

The recommended Go verifier, [vaid-go](https://github.com/Shrike-Security/vaid-go),
has run this pack and reproduced its expected results. It is an independent,
clean-room implementation built by Shrike Security from the published
specification alone — Apache-2.0, pre-release, maintained by Shrike Security
(not this repository) — and runs the frozen conformance vectors above plus
Shrike's own vectors; it ships without this pack.

This directory is part of the `solara-associates/vaid` repository and is
covered by the repository's [`LICENSE`](../../LICENSE) (Apache-2.0) and
[`NOTICE`](../../NOTICE), the same as every other file here.
