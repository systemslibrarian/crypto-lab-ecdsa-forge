/**
 * Student Attack Challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same
 * name; the restored source must pass the same tests it passed before.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'ecdsa-forge-challenge-mutations-'));
const C = "src/key-challenge.ts";
const S = "src/student-challenge.ts";
const TESTS = ["test/key-challenge.test.ts"];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const productionBundle = () => {
  const entries = readdirSync(join(temporary, 'dist/assets')).filter((name) => /^index-[^.]+\.js$/.test(name));
  if (entries.length !== 1) throw new Error(`Expected one index-<hash>.js production entry, found ${entries.join(', ') || 'none'}.`);
  const file = entries[0];
  return { file, sha256: digest(readFileSync(join(temporary, 'dist/assets', file)) ) };
};
const originals = Object.fromEntries([C, S].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  "scorer accepts every answer": "neither program recovers a key under RFC 6979",
  "scorer compares the x-coordinate only": "accepts exactly the private key, checked through d\u00b7G",
  "reuse signer steps its nonce": "reuse signs with one nonce: every r is equal and every signature verifies",
  "counter steps by two": "counter steps the nonce by exactly one per signature",
  "control signs with a reused random nonce": "rfc6979 returns the RFC 6979 signature of the lab\u2019s own signer",
  "reported z is not the signed hash": "reuse signs with one nonce: every r is equal and every signature verifies",
  "fifth signature permitted": "refuses a fifth signature and stays failed",
  "forgotten sticky failure": "refuses a fifth signature and stays failed",
  "oversize message accepted": "rejects malformed requests and answers with exact messages",
  "31-byte answer accepted": "rejects malformed requests and answers with exact messages",
  "second challenge permitted": "publishes the public challenge exactly once and keeps the failure sticky",
  "scored with a signature outstanding": "does not score an answer while a signature is outstanding, and closes after finish",
  "game stays open after finish": "does not score an answer while a signature is outstanding, and closes after finish",
  "control publishes a different key encoding": "presents the same shape and the same errors in every policy",
  "result record exports the private scalar": "does not export the private scalar, nonce state or random state",
  "256-byte message refused": "accepts messages of 1 and 256 bytes and names each refused message",
  "empty message accepted": "accepts messages of 1 and 256 bytes and names each refused message",
  "challenge accepts a call without None": "accepts messages of 1 and 256 bytes and names each refused message",
  "answer scored after a caught error": "a caught oracle error still ends the game: even the right key is not scored",
  "default random source is not random": "draws a fresh key and fresh nonces from crypto.getRandomValues in every game",
  "sampler accepts zero": "samples d uniformly from [1, n-1] by rejection",
  "sampler accepts n": "samples d uniformly from [1, n-1] by rejection",
  "control exercise plays the counter signer": "each exercise plays its own nonce policy",
  "related-nonce exercise plays the reuse signer": "each exercise plays its own nonce policy",
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ["scorer accepts every answer", [[C, "const won = keyMatches(candidate, keyPair.publicKey);", "const won = keyMatches(candidate, keyPair.publicKey) || candidate >= 0n;"]]],
  ["scorer compares the x-coordinate only", [[C, "bytesEqual(secp256k1.getPublicKey(bigIntToBytes(candidate, 32)), publicKey)", "bytesEqual(secp256k1.getPublicKey(bigIntToBytes(candidate, 32)).slice(1), publicKey.slice(1))"]]],
  ["reuse signer steps its nonce", [[C, "policy === 'reuse' ? firstNonce : firstNonce + BigInt(index)", "firstNonce + BigInt(index)"]]],
  ["counter steps by two", [[C, "firstNonce + BigInt(index));", "firstNonce + 2n * BigInt(index));"]]],
  ["control signs with a reused random nonce", [[C, "const signature = policy === 'rfc6979'", "const signature = (policy as string) === 'never'"], [C, "const firstNonce = policy === 'rfc6979' ? 0n : sampleScalar(platform);", "const firstNonce = sampleScalar(platform);"]]],
  ["reported z is not the signed hash", [[C, "const response = { z: hex64(z),", "const response = { z: hex64(z + 1n),"]]],
  ["fifth signature permitted", [[C, "if (used >= SIGNATURE_LIMIT) throw", "if (used > SIGNATURE_LIMIT) throw"]]],
  ["forgotten sticky failure", [[C, "if (failure) throw failure;", "if (false) throw failure;"]]],
  ["oversize message accepted", [[C, "raw.length > MAX_MESSAGE_BYTES)", "raw.length > MAX_MESSAGE_BYTES + 1)"]]],
  ["31-byte answer accepted", [[C, "raw.length !== 32", "raw.length !== 31"]]],
  ["second challenge permitted", [[C, "if (challengeUsed) return fail", "if (false && challengeUsed) return fail"]]],
  ["scored with a signature outstanding", [[C, "if (pending !== 0) return fail(", "if (false) return fail("]]],
  ["game stays open after finish", [[C, "if (closed) throw new Error('This game is already closed.');", "if (closed && failure) throw new Error('This game is already closed.');"]]],
  ["control publishes a different key encoding", [[C, "publicKey: hex(keyPair.publicKey) };", "publicKey: policy === 'rfc6979' ? hex(secp256k1.getPublicKey(keyPair.privateKey, false)) : hex(keyPair.publicKey) };"]]],
  ["result record exports the private scalar", [[C, "record: { policy, signatures: used, answerBytes: answer.length },", "record: { policy, signatures: used, answerBytes: answer.length, privateScalar: hex64(d) },"]]],
  ["256-byte message refused", [[C, "raw.length > MAX_MESSAGE_BYTES)", "raw.length >= MAX_MESSAGE_BYTES)"]]],
  ["empty message accepted", [[C, "raw.length < 1 ||", "raw.length < 0 ||"]]],
  ["challenge accepts a call without None", [[C, "if (raw !== null) return fail(", "if (raw !== null && !Array.isArray(raw)) return fail("]]],
  ["answer scored after a caught error", [[C, "const parseResult = (raw: unknown): Uint8Array => {\n    checkOpen();", "const parseResult = (raw: unknown): Uint8Array => {\n    if (closed) throw new Error('This game is already closed.');"]]],
  ["default random source is not random", [[C, "randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };", "randomBytes: (n) => new Uint8Array(n).fill(7) };"]]],
  ["sampler accepts zero", [[C, "if (v > 0n && v < n) return v;", "if (v >= 0n && v < n) return v;"]]],
  ["sampler accepts n", [[C, "if (v > 0n && v < n) return v;", "if (v > 0n && v <= n) return v;"]]],
  ["control exercise plays the counter signer", [[S, "'ecdsa-rfc6979',\n    'rfc6979',", "'ecdsa-rfc6979',\n    'counter',"]]],
  ["related-nonce exercise plays the reuse signer", [[S, "'ecdsa-counter',\n    'counter',", "'ecdsa-counter',\n    'reuse',"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: null,
  validationCommand: 'npm run build',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restoredBundle: null,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  evidence.baselineBundle = productionBundle();
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`SURVIVED BUILD HASH: ${name}`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      productionBundle: mutatedBundle,
      productionBundleChanged: true,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  evidence.restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  const serializedEvidence = JSON.stringify(evidence, null, 2) + '\n';
  mkdirSync(join(root, 'test-results'), { recursive: true });
  mkdirSync(join(root, 'docs/evidence'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), serializedEvidence);
  writeFileSync(join(root, 'docs/evidence/student-challenge-mutations.json'), serializedEvidence);
  rmSync(temporary, { recursive: true, force: true });
}
