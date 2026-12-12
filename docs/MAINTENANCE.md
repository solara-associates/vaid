# Maintenance

This is a short runbook for what "clean" means for this repository and how
it is kept that way. It is not a design document; it describes the
mechanisms already in place plus the two GitHub settings that complete them.

## What "clean" means here

1. `main` always equals `origin/main`. Nobody keeps a divergent local
   `main`; if a local checkout drifts, it is discarded and re-cloned rather
   than reconciled by hand.
2. Direct pushes to `main` are blocked. Every change lands through a pull
   request, which runs the full CI suite in `.github/workflows/ci.yml`
   before it can merge.
3. Merged branches never accumulate on the remote, because "Automatically
   delete head branches" is enabled for this repository (see below).
4. No checkout is ever left with uncommitted or stashed work between
   sessions. Each piece of work gets its own dedicated checkout or worktree,
   and that checkout is either committed, pushed, and removed, or explicitly
   abandoned and recorded as such; it is never left sitting dirty.
5. Issues and pull requests that go quiet are labelled, never silently
   closed. See the stale policy below.

## Current state, as verified from the GitHub API

As of this writing:

- Branch protection on `main` already requires a pull request with at least
  one approval, requires the CI status checks to pass, and blocks force
  pushes and branch deletion. Admin enforcement is on.
- "Automatically delete head branches" is **not yet enabled** on this
  repository. This is the one setting left for Allan to turn on; see the
  click path below.

## Branch protection on main

**Click path:** repository Settings > Branches > add (or edit) a rule for
`main` > check "Require a pull request before merging". The required status
checks and approval count are already configured; this step only needs
re-confirming if the rule is ever recreated from scratch.

## Automatically delete head branches

**Click path:** repository Settings > General > Pull Requests > check
"Automatically delete head branches".

With this on, a branch's remote copy disappears the moment its pull request
merges, so merged feature branches never pile up. Nothing else needs to run
to achieve this; it is a one-time setting.

## Monthly VAID hygiene check

Once a month, a maintainer (or an agent asked to do so) should check that
the automation above is still doing its job:

- List open pull requests and branches; confirm there are no merged
  branches still present on the remote (if there are, the auto-delete
  setting has been turned off and should be re-enabled).
- Confirm `main` on the remote matches what the last merged pull request
  produced, and that no checkout anywhere has pushed to `main` directly.
- Skim the `stale` label on issues and pull requests for anything that
  should actually be closed, re-prioritised, or exempted with one of the
  labels below.
- Confirm the `stale.yml` workflow has actually run in the last week
  (Actions tab) rather than silently failing.

This check produces a short note, not a document; it is about catching
drift early, not generating paperwork.

## Stale issue and pull request policy

`.github/workflows/stale.yml` runs weekly and:

- Labels an issue or pull request `stale` after 60 days with no activity,
  and posts one comment explaining why and what to do about it.
- Never closes anything. `days-before-close` is set to `-1`, which disables
  the close step entirely, for both issues and pull requests.
- Removes the `stale` label automatically the moment there is a new comment
  or commit, so the label never lingers past the activity that should have
  cleared it.
- Exempts anything labelled `pinned`, `security`, `keep`, or `enhancement`
  from ever being marked stale.

The intent is to surface inactive work for a human to triage, not to tidy
the tracker by deleting history. If something should actually be closed,
that is a deliberate decision a maintainer makes, not something automation
decides on their behalf.
