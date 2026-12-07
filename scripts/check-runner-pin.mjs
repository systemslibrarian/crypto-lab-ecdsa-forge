#!/usr/bin/env node
/** Only an explicit, reviewed change may move the shared student runner. */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dependency = 'crypto-lab-hidden-bit';
const immutableUrl = /^git\+https:\/\/github\.com\/systemslibrarian\/crypto-lab-hidden-bit\.git#[a-f0-9]{40}$/;
const commit = /^[a-f0-9]{40}$/;

/** Compare only this dependency; unrelated grouped updates stay eligible. */
export function runnerPin(manifest, lock) {
  const declared = manifest?.dependencies?.[dependency];
  const locked = lock?.packages?.['']?.dependencies?.[dependency];
  const installed = lock?.packages?.[`node_modules/${dependency}`];
  const resolved = installed?.resolved;
  const integrity = installed?.integrity;
  if (typeof declared !== 'string' || !immutableUrl.test(declared)) {
    throw new Error('The shared runner must use the reviewed Git HTTPS URL and a full 40-character commit SHA.');
  }
  if (locked !== declared || resolved !== declared) {
    throw new Error('The manifest, root lock declaration, and resolved runner commit must agree exactly.');
  }
  if (typeof integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(integrity)) {
    throw new Error('The locked shared runner must retain its SHA-512 package integrity.');
  }
  return { declared, locked, resolved, integrity };
}

export function runnerUnchanged(baseManifest, baseLock, headManifest, headLock) {
  return JSON.stringify(runnerPin(baseManifest, baseLock)) === JSON.stringify(runnerPin(headManifest, headLock));
}

export function readCommitFiles(ref, cwd = process.cwd()) {
  if (!commit.test(ref)) throw new Error('A full commit SHA is required for the trusted-base comparison.');
  const read = (name) => JSON.parse(execFileSync('git', ['show', `${ref}:${name}`], {
    cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024,
  }));
  // Missing objects, missing files and malformed JSON throw; none allow merge.
  return { manifest: read('package.json'), lock: read('package-lock.json') };
}

export function main(args = process.argv.slice(2)) {
  if (args.length === 0) {
    runnerPin(JSON.parse(readFileSync('package.json', 'utf8')), JSON.parse(readFileSync('package-lock.json', 'utf8')));
    console.log('The shared runner uses one reviewed immutable Git pin and retained package integrity.');
    return;
  }
  if (args.length !== 4 || args[0] !== '--base' || args[2] !== '--head') {
    throw new Error('Use no arguments for the current tree, or --base FULL_SHA --head FULL_SHA.');
  }
  const base = readCommitFiles(args[1]);
  const head = readCommitFiles(args[3]);
  const unchanged = runnerUnchanged(base.manifest, base.lock, head.manifest, head.lock);
  // The workflow appends this exact boolean to GITHUB_OUTPUT. Any thrown error
  // fails the guard step; only the literal true makes the merge step eligible.
  console.log(`unchanged=${unchanged}`);
  if (!unchanged) console.error('Shared runner pin changed: this pull request requires explicit manual review and merge.');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
