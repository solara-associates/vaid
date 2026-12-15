// Fixture test for ecosystemCoverageFailures() (see vaid#105): a `shipped`
// capability whose `packages` list omits a registry named in its own
// `ecosystems` must fail, not pass silently. Run: node scripts/verify-capabilities.test.mjs
//
// Pure and network-free: this imports the function directly rather than
// running the whole script, so it never hits a registry or GitHub API.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ecosystemCoverageFailures } from './verify-capabilities.mjs';

const FULL_CAP = {
  id: 'example-capability',
  status: 'shipped',
  ecosystems: ['crates.io', 'pypi', 'npm'],
  packages: [
    { registry: 'crates.io', package: 'vaid-example', version: '1.0.0' },
    { registry: 'pypi', package: 'vaid-example', version: '1.0.0' },
    { registry: 'npm', package: 'vaid-example', version: '1.0.0' },
  ],
};

test('positive control: full coverage reports no failures', () => {
  assert.deepEqual(ecosystemCoverageFailures(FULL_CAP), []);
});

test('an ecosystem with no package entry fails, not passes silently', () => {
  const partial = {
    ...FULL_CAP,
    packages: FULL_CAP.packages.filter((p) => p.registry !== 'npm'),
  };
  const failures = ecosystemCoverageFailures(partial);
  assert.equal(failures.length, 1);
  assert.match(failures[0], /no package entry for npm/);
  assert.match(failures[0], /under-reports/);
});

test('a capability with no declared ecosystems is not checked for coverage', () => {
  const { ecosystems, ...noScope } = FULL_CAP;
  assert.deepEqual(ecosystemCoverageFailures(noScope), []);
});
