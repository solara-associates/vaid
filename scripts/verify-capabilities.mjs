// Capabilities VERIFICATION check — proves docs/capabilities.json matches reality,
// not merely that copies of it agree (that is the separate drift check).
//
// Rules (see docs/adr/0002-capabilities-manifest.md):
//  - status "shipped" with a package version  -> that version MUST be published on
//    its registry (crates.io / PyPI / npm). Fail if not.
//  - status "shipped" with no published package -> MUST carry a repo_ref (a file
//    path that exists, or a merged PR). Fail if it does not resolve.
//  - status "roadmap"/"planned" blocked on a PR -> that PR MUST still be OPEN. A
//    capability blocked on a MERGED/closed PR is a status that should have flipped.
//  - blocked_on {type:"decision"} has no automated check (human-owned) — reported.
//
// Fails LOUDLY on any mismatch, and fails CLOSED on network failure (never passes
// without verifying). Same posture as the conformance-vector checks.
//
// Run: node scripts/verify-capabilities.mjs   (also wired into CI)

import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const UA = { 'User-Agent': 'solara-vaid-capabilities-check' };
const MANIFEST = new URL('../docs/capabilities.json', import.meta.url);
const REPO_ROOT = new URL('../', import.meta.url);

// Authenticated GitHub API calls get 1,000 req/hour per repo instead of the
// 60/hour per IP an unauthenticated call shares with every other job on the
// runner's outbound address. Running locally without a token is legitimate
// and still works at the unauthenticated limit; say which mode ran so a
// green local run is never mistaken for a green authenticated one.
const GITHUB_TOKEN = process.env.GITHUB_TOKEN;
const GITHUB_API_HEADERS = {
  ...UA,
  Accept: 'application/vnd.github+json',
  ...(GITHUB_TOKEN ? { Authorization: `Bearer ${GITHUB_TOKEN}` } : {}),
};
console.log(
  GITHUB_TOKEN
    ? 'GitHub API calls: authenticated (GITHUB_TOKEN set).'
    : 'GitHub API calls: unauthenticated (no GITHUB_TOKEN) — 60 req/hour limit applies.',
);

const failures = [];
const notes = [];
const fail = (id, msg) => failures.push(`  ✗ [${id}] ${msg}`);

// Fetch that fails CLOSED: a thrown error or an unexpected status is a hard failure
// for the caller, never a silent pass.
async function fetchStatus(url) {
  let res;
  try {
    res = await fetch(url, { headers: UA });
  } catch (e) {
    throw new Error(`network error fetching ${url}: ${e.message}`);
  }
  return res.status;
}

async function registryPublished(reg, pkg, version) {
  const url =
    reg === 'crates.io' ? `https://crates.io/api/v1/crates/${pkg}/${version}`
    : reg === 'pypi'     ? `https://pypi.org/pypi/${pkg}/${version}/json`
    : reg === 'npm'      ? `https://registry.npmjs.org/${pkg}/${version}`
    : null;
  if (!url) throw new Error(`unknown registry '${reg}'`);
  const s = await fetchStatus(url);
  if (s === 200) return true;
  if (s === 404) return false;
  // Any other status (5xx, rate-limit, redirect) — cannot confirm -> fail closed.
  throw new Error(`unexpected HTTP ${s} from ${reg} for ${pkg}@${version}`);
}

// Pure, network-free: the manifest's declared `ecosystems` scope for a shipped
// capability versus the registries its own `packages` actually cover. Exported
// so it can be fixture-tested directly (see verify-capabilities.test.mjs)
// without a registry round-trip.
export function ecosystemCoverageFailures(cap) {
  if (!cap.ecosystems) return [];
  const versioned = (cap.packages || []).filter((p) => p.version);
  const covered = new Set(versioned.map((p) => p.registry));
  return cap.ecosystems
    .filter((eco) => !covered.has(eco))
    .map((eco) => `declares ecosystems [${cap.ecosystems.join(', ')}] but has no package entry for ${eco} — the manifest under-reports`);
}

async function prState(repo, number) {
  let res;
  try {
    res = await fetch(`https://api.github.com/repos/${repo}/pulls/${number}`, {
      headers: GITHUB_API_HEADERS,
    });
  } catch (e) {
    throw new Error(`network error fetching PR ${repo}#${number}: ${e.message}`);
  }
  if (res.status !== 200) throw new Error(`unexpected HTTP ${res.status} for PR ${repo}#${number}`);
  const j = await res.json();
  return { state: j.state, merged: Boolean(j.merged_at) };
}

async function main() {
const manifest = JSON.parse(readFileSync(MANIFEST));

for (const cap of manifest.capabilities) {
  const id = cap.id;
  try {
    if (cap.status === 'shipped') {
      const versioned = (cap.packages || []).filter((p) => p.version);
      if (versioned.length > 0) {
        for (const p of versioned) {
          const ok = await registryPublished(p.registry, p.package, p.version);
          if (!ok) fail(id, `claims shipped, but ${p.package}@${p.version} is NOT published on ${p.registry}`);
        }
        // The loop above is driven by `packages`, which is the manifest's own
        // list — it can never catch an OMITTED registry, only a wrong version
        // on one that is present. `ecosystems` is the capability's declared
        // scope; an in-scope registry absent from `packages` is the manifest
        // under-reporting what it claims to have shipped everywhere.
        for (const msg of ecosystemCoverageFailures(cap)) fail(id, msg);
      } else if (cap.repo_ref) {
        if (cap.repo_ref.path) {
          if (!existsSync(fileURLToPath(new URL(cap.repo_ref.path, REPO_ROOT))))
            fail(id, `shipped repo_ref path does not exist: ${cap.repo_ref.path}`);
        } else if (cap.repo_ref.pr) {
          const { merged } = await prState(cap.repo_ref.pr.repo, cap.repo_ref.pr.number);
          if (!merged) fail(id, `shipped, but repo_ref PR #${cap.repo_ref.pr.number} is not merged`);
        } else {
          fail(id, `shipped repo_ref must have a path or pr`);
        }
      } else {
        fail(id, `status shipped but no published package version and no repo_ref to verify`);
      }
    } else if (cap.status === 'roadmap' || cap.status === 'planned') {
      const b = cap.blocked_on;
      if (b && b.type === 'pr') {
        const { state, merged } = await prState(b.repo, b.number);
        if (merged || state !== 'open')
          fail(id, `status ${cap.status} blocked on ${b.repo}#${b.number}, but that PR is ${merged ? 'MERGED' : state} — status should have flipped`);
      } else if (b && b.type === 'decision') {
        notes.push(`  · [${id}] ${cap.status}, blocked on decision: ${b.ref} (human-owned; no automated check)`);
      } else {
        notes.push(`  · [${id}] ${cap.status} with no verifiable blocker`);
      }
    } else {
      fail(id, `unknown status '${cap.status}'`);
    }
  } catch (e) {
    // Fail CLOSED: an inability to verify is a failure, not a pass.
    fail(id, `could not verify (failing closed): ${e.message}`);
  }
}

if (notes.length) console.log('Notes:\n' + notes.join('\n'));

if (failures.length) {
  console.error(`\n✗ CAPABILITIES VERIFICATION FAILED — the manifest does not match reality:\n${failures.join('\n')}\n`);
  process.exit(1);
}
console.log(`\n✓ capabilities.json verified against reality — ${manifest.capabilities.length} capabilities, all consistent.`);
}

// Only run the live check when executed directly (`node verify-capabilities.mjs`),
// never on import — verify-capabilities.test.mjs imports ecosystemCoverageFailures
// without wanting a registry round-trip or a process.exit.
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  await main();
}
