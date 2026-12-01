# Changelog

All notable changes to `vaid-skill`. This project follows semantic versioning.

## 0.3.0 — unreleased

**STILL HELD. This release does not publish until SYNTHERA production runs the
`vaid-mint` version this package depends on** — the sync rule, vaid#138, which
is still OPEN. The hold has not been satisfied and the bar has in fact MOVED:
it was written for the 0.11.0 cutover, and the dependency is now `^0.12.0`.
Production is not on either. Pushing the release tag publishes a package whose
own test for a real substrate-minted VAID is `skip`ped.

**Why 0.3.0 and not 0.2.0, which was never published.** The number was free —
npm has only 0.1.0–0.1.3 and no `npm-vaid-skill-v0.2.0` tag exists — so
shipping 0.2.0 was available. It is the wrong answer anyway, because `0.2.0`
had already been *written down* as one specific release: the `^0.11.0`
cutover, with its own hold and its own known gap, and vaid#138 refers to it by
that number. Since then the dependencies moved twice more, the second time
across the RFC 9421 wire-format change in `vaid-pop` 0.7.0. Reusing 0.2.0
would make one version number denote two different dependency sets depending
on whether you read the changelog or the manifest — and the 0.2.0 entry is
cited in an open issue, so the stale reading is the one someone follows.

### Changed

- **`vaid-pop` dependency bumped to `^0.7.0`, which is the RFC 9421 cutover**
  (vaid-pop 0.3.0 on crates.io/PyPI, 0.7.0 on npm — the npm line is ahead
  because legacy `npm-v0.4.0`–`0.6.0` tags shadow those numbers). Request
  signing is now RFC 9421 HTTP Message Signatures with RFC 9530
  `Content-Digest` over `@method @authority @path @query content-digest`,
  replacing the custom scheme that signed `SHA-256(JCS(payload))`. This is a
  wire-format change: a `vaid present` from this release is not verifiable by
  a pre-0.7.0 verifier, and vice versa.

  **The old range was not broken — it RESOLVED.** `^0.4.0` picked up
  `vaid-pop@0.3.1`, the last npm release before the cutover, so every check
  stayed green while the skill shipped the superseded scheme. A range that
  resolves is indistinguishable from a range that resolves to the right thing;
  only reading what npm actually installed showed it.

- **`vaid-mint` dependency bumped to `^0.12.0`** (from the `^0.11.0` written
  into the unpublished 0.2.0 entry below), matching the vaid-mint release that
  depends on `vaid-pop` 0.3.

### Folded in from 0.2.0, which was never published

- **`vaid-mint` dependency bumped from `^0.8.0` to `^0.11.0`.** `--scope`
  entries are now built with the SDK's own `prefixEntry`, matching the v4
  typed `scope_boundary` form (ADR-0009) that `vaid-mint` >= 0.10.0 requires
  at mint time and every verifier requires on the wire. `vaid verify` and
  `vaid present` still read a legacy bare-string (v3) boundary when a holder
  presents one; only minting changed shape.

### Known gap

- **`test/vectors/production-vaid.json` is sig_version 3** and is refused by
  vaid-mint 0.11.0's verifier (the v3 and v4 canonical signing bytes differ,
  so the old signature does not verify under the v4 recomputation). The test
  covering it is marked `skip` rather than weakened or deleted — see vaid#138.
  Resolved when production is confirmed on the depended-upon vaid-mint — now
  0.12.0, not the 0.11.0 this gap was first written against — and the fixture
  is refreshed with a genuine v4 capture. STILL OPEN at 0.3.0: the only
  evidence that a real substrate-minted VAID verifies is a skipped test.

## 0.1.3 — 2026-08-10

### Fixed

- **`vaid --help` exited 1.** Asking for help is not a usage error. A bare `vaid`
  with nothing to do still exits 1; `--help` and `help` now exit 0, so a reader's
  `vaid --help && …` no longer stops.

### Added

- **`test/documented-commands.sh`** — runs the commands in README.md and SKILL.md
  **verbatim, through `npx`, against the published package**, from a clean HOME and
  cache. This is the check that was missing: every earlier test invoked the program
  through `node install.mjs` or `./node_modules/.bin`, so all of them passed while
  the published instruction (`npx vaid-skill-install`) was unrunnable. It pins that
  defect as a control, asserts `npx` without `-p` cannot reach the `vaid` bin, and
  fails if a command appears in the docs without coverage here.

  It found the `--help` bug above on its first run.

## 0.1.2 — 2026-08-10

### Fixed

- **`npx vaid-skill-install` never worked.** It was the first command in 0.1.0's and
  0.1.1's README, and it 404s. `npx <name>` resolves `<name>` as a **package** and
  then runs the bin matching it; there is no package called `vaid-skill-install`, so
  npx failed before reaching the bin. It only ever worked for someone who had
  already installed the package locally — that is, never for a first-time reader,
  which is the only reader that command is for.

  **`npx vaid-skill` is now the installer.** The package name is the only
  single-token form npx can resolve, and "npx *package*" reading as "set up
  *package*" is what the command looked like it meant all along. The
  `vaid-skill-install` bin is kept as an explicit alias for local installs.

- **The CLI needs `-p` over npx**, for the same reason: `npx -p vaid-skill vaid …`.
  Every documented invocation is corrected, including the one `vaid mint` prints
  when it tells you how the recipient can check what you just sent.

- **The installer refuses a stray CLI verb.** `npx vaid-skill` and
  `npx -p vaid-skill vaid` are one flag apart, so `npx vaid-skill verify <envelope>`
  used to install the skill and report success while verifying nothing. It now exits
  2 and prints the command the reader meant.

### Not changed

Verification, minting, the envelope format and the trust anchor are untouched.
`src/verify-core.mjs`, `src/envelope.mjs`, `src/delegate.mjs`, `src/store.mjs` and
`trust-anchor.json` are byte-identical to 0.1.1.

## 0.1.1 — 2026-08-10

### Fixed

- **Corrected the explanation of why the decode recipe needs padding.** 0.1.0's
  `SKILL.md` and `README.md` said `base64 -d` "requires padding" and "rejects
  unpadded input". It does neither. It **accepts** unpadded base64url and
  **silently drops the final partial group**, returning a document short by one or
  two bytes — with no error and nothing on stderr. What comes back is JSON missing
  its last brace, so the failure presents as *your credential is invalid JSON*
  when the credential is intact and the command is wrong.

  Measured on macOS: without the padding loop, 27 of 40 freshly minted envelopes
  decoded to truncated JSON. Only envelopes whose token length is ≡ 0 mod 4
  survive, and that length varies per mint because the signature is an array of
  1-to-3-digit numbers — so it works often enough to look intermittent.

  The recipe printed in 0.1.0 was already correct and is unchanged; the padding
  loop was there. Only the reason given for it was wrong, and it was wrong in the
  file agents read, which would leave a reader with a false model of the failure
  they are most likely to hit.

### Not changed

Nothing executable. Every file under `src/`, plus `install.mjs`,
`trust-anchor.json` and `.claude-plugin/plugin.json`, is **byte-identical** to
0.1.0 — verified by hash against the `vaid-skill-v0.1.0` tag. This release moves
documentation only.

## 0.1.0 — 2026-08-10

Initial release. Four verbs — `mint`, `present`, `verify`, `revoke` — wrapping the
published `vaid-mint` and `vaid-pop` SDKs. No cryptography of its own.

- The single-line `vaid1:` **envelope**, so a VAID can be pasted into a message and
  checked by whoever receives it.
- A **plural verdict** keeping authenticity, expiry, delegation, issuer identity
  and revocation apart. Revocation is always reported NOT CHECKED, on every path
  including rejections: there is no published revocation list to consult.
- A **pinned trust anchor**, byte-checked in CI against the vaid repo's
  `docs/kernel-keys.json`, so `verify` works with the network off.
- An installer covering Claude Code, Codex, Cursor, Gemini CLI and Copilot.
