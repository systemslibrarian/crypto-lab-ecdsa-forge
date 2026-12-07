import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readCommitFiles, runnerPin, runnerUnchanged } from '../scripts/check-runner-pin.mjs';

const name = 'crypto-lab-hidden-bit';
const url = (sha) => `git+https://github.com/systemslibrarian/crypto-lab-hidden-bit.git#${sha}`;
function fixture(sha = 'a'.repeat(40), integrity = 'sha512-YWJjZA==') {
  return {
    manifest: { dependencies: { [name]: url(sha), other: '^1.0.0' } },
    lock: { packages: {
      '': { dependencies: { [name]: url(sha), other: '^1.0.0' } },
      [`node_modules/${name}`]: { resolved: url(sha), integrity },
      'node_modules/other': { version: '1.0.0', integrity: 'unrelated' },
    } },
  };
}

test('a normal grouped dependency update preserves the reviewed runner', () => {
  const base = fixture();
  const head = fixture();
  head.manifest.dependencies.other = '^1.1.0';
  head.lock.packages[''].dependencies.other = '^1.1.0';
  head.lock.packages['node_modules/other'].version = '1.1.0';
  assert.equal(runnerUnchanged(base.manifest, base.lock, head.manifest, head.lock), true);
});

test('a runner bump inside a grouped update requires manual review', () => {
  const base = fixture();
  const head = fixture('b'.repeat(40));
  head.manifest.dependencies.other = '^1.1.0';
  assert.equal(runnerUnchanged(base.manifest, base.lock, head.manifest, head.lock), false);
});

test('lock-only runner integrity changes are ineligible for automatic merge', () => {
  const base = fixture();
  const head = fixture('a'.repeat(40), 'sha512-ZGlmZmVyZW50');
  assert.equal(runnerUnchanged(base.manifest, base.lock, head.manifest, head.lock), false);
});

test('missing, moving, mismatched and non-HTTPS runner pins fail closed', () => {
  for (const change of [
    ({ manifest }) => { delete manifest.dependencies[name]; },
    ({ manifest }) => { manifest.dependencies[name] = url('main'); },
    ({ manifest }) => { manifest.dependencies[name] = url('a'.repeat(7)); },
    ({ manifest }) => { manifest.dependencies[name] = url('a'.repeat(40)).replace('git+https:', 'git+ssh:'); },
    ({ lock }) => { delete lock.packages['']; },
    ({ lock }) => { lock.packages[''].dependencies[name] = url('b'.repeat(40)); },
    ({ lock }) => { lock.packages[`node_modules/${name}`].resolved = url('b'.repeat(40)); },
    ({ lock }) => { delete lock.packages[`node_modules/${name}`].integrity; },
    ({ lock }) => { lock.packages[`node_modules/${name}`].integrity = ''; },
  ]) {
    const candidate = fixture();
    change(candidate);
    assert.throws(() => runnerPin(candidate.manifest, candidate.lock));
  }
});

test('the commit reader reads exact Git objects and fails closed on unavailable files', () => {
  const directory = mkdtempSync(join(tmpdir(), 'runner-pin-policy-'));
  const git = (...args) => execFileSync('git', args, { cwd: directory, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git('init', '--quiet');
    const expected = fixture();
    writeFileSync(join(directory, 'package.json'), JSON.stringify(expected.manifest));
    writeFileSync(join(directory, 'package-lock.json'), JSON.stringify(expected.lock));
    git('add', 'package.json', 'package-lock.json');
    git('-c', 'user.name=Pin policy fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'valid fixture');
    const full = git('rev-parse', 'HEAD');
    // The working tree may differ: the comparison must still read the commit.
    writeFileSync(join(directory, 'package.json'), 'not JSON');
    assert.deepEqual(readCommitFiles(full, directory), expected);
    assert.throws(() => readCommitFiles('HEAD', directory));
    assert.throws(() => readCommitFiles('0'.repeat(40), directory));
    git('rm', '--quiet', 'package-lock.json');
    git('-c', 'user.name=Pin policy fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'missing lock fixture');
    assert.throws(() => readCommitFiles(git('rev-parse', 'HEAD'), directory));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('the repository lock and manifest retain the same immutable runner pin', () => {
  runnerPin(JSON.parse(readFileSync(new URL('../package.json', import.meta.url))), JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url))));
});
