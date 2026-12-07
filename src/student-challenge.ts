import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createKeyChallenge, type NoncePolicy } from './key-challenge';

const HELPERS = `  const big = (h) => BigInt('0x' + h);
  const mod = (a) => ((a % n) + n) % n;
  const inv = (a) => {               // extended Euclid: a^-1 mod n
    let [r0, r1, t0, t1] = [mod(a), n, 1n, 0n];
    while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [t0, t1] = [t1, t0 - q * t1]; }
    return mod(t0);
  };`;

/** Two signatures under one nonce: two equations, two unknowns. */
export const REUSE_ATTACK = `async function attack(oracle) {
  const game = await oracle.challenge(null);
  const n = BigInt('0x' + game.n);
${HELPERS}
  const a = await oracle.sign(new Uint8Array([1]));
  const b = await oracle.sign(new Uint8Array([2]));
  const [z1, r, s1] = [big(a.z), big(a.r), big(a.s)];
  const [z2, s2] = [big(b.z), big(b.s)];
  // s = k^-1 (z + r d), with the same k and r in both signatures:
  const k = mod((z1 - z2) * inv(s1 - s2));
  const d = mod((s1 * k - z1) * inv(r));
  return d.toString(16);
}`;

/** Two signatures whose nonces differ by a known step: k2 = k1 + 1. */
export const COUNTER_ATTACK = `async function attack(oracle) {
  const game = await oracle.challenge(null);
  const n = BigInt('0x' + game.n);
${HELPERS}
  const a = await oracle.sign(new Uint8Array([1]));
  const b = await oracle.sign(new Uint8Array([2]));
  const [z1, r1, s1] = [big(a.z), big(a.r), big(a.s)];
  const [z2, r2, s2] = [big(b.z), big(b.r), big(b.s)];
  // s1 k = z1 + r1 d   and   s2 (k + 1) = z2 + r2 d.  Eliminate k:
  const d = mod((s1 * z2 - s2 * z1 - s1 * s2) * inv(s2 * r1 - s1 * r2));
  return d.toString(16);
}`;

const starter = `async function attack(oracle) {
  // await oracle.challenge(null) → { curve, n, publicKey } (hex strings).
  // await oracle.sign(bytes) → { z, r, s } (hex), z being the hash ECDSA signs.
  // At most 4 signatures. Return the private key d as lowercase hex.
  // You win if d·G is the public key.
  const game = await oracle.challenge(null);
  const sig = await oracle.sign(new Uint8Array([1]));
  return '1';   // replace with your own algebra
}`;

const apiHint = 'async function attack(oracle) → the private key d as lowercase hex. await oracle.challenge(null) → { curve, n, publicKey }; await oracle.sign(Uint8Array) → { z, r, s }, at most 4 times.';

function exercise(id: string, policy: NoncePolicy, label: string, description: string, worked: StudentExercise<string>['worked']): StudentExercise<string> {
  return {
    id, label, description, apiHint, starter, worked,
    inputHint: 'Each game: a fresh secp256k1 key pair. Your program may ask for up to 4 signatures on messages of its choice (1 to 256 bytes each) and sees only the public key, n, and each signature with its hash z.',
    metric: { kind: 'forgery' },
    createGame: () => createKeyChallenge(policy),
  };
}

export const keyExercises: readonly StudentExercise<string>[] = [
  exercise('ecdsa-reuse', 'reuse', 'Nonce reuse: one random k for every signature',
    'The signer drew one random nonce and signs everything with it, the failure behind the 2010 PS3 key recovery.',
    {
      source: REUSE_ATTACK,
      title: 'Two equations, two unknowns',
      prediction: 'Success 1. Both signatures share r, so subtracting them leaves k = (z1 − z2)/(s1 − s2) and then d = (s1·k − z1)/r. It fails only if s1 = s2, a chance of about 1 in 2^256.',
      explanation: 'This is the same algebra as the Nonce-reuse exhibit above, now written by you and run on a key you never see. The answer is checked by computing d·G, not by comparing to a stored value.',
    }),
  exercise('ecdsa-counter', 'counter', 'Related nonces: k, then k + 1, k + 2, …',
    'Every nonce is different, but each is the previous one plus one. No r repeats, so a reuse check would pass.',
    {
      source: COUNTER_ATTACK,
      title: 'Eliminate a known nonce step',
      prediction: 'Success 1. The two equations s1·k = z1 + r1·d and s2·(k + 1) = z2 + r2·d are still linear in k and d, so d = (s1·z2 − s2·z1 − s1·s2)/(s2·r1 − s1·r2). The reuse program scores 0 here, because its r values no longer match.',
      explanation: 'Distinct nonces are not enough: any nonce related to another by a known step leaks the key the same way. This is the case the README cites from ePrint 2025/705. Try it: what changes if the step were unknown but small? (A third signature lets you check each guess.)',
    }),
  exercise('ecdsa-rfc6979', 'rfc6979', 'Control: RFC 6979 deterministic nonces',
    'Each nonce is derived from the private key and the message hash with HMAC-DRBG, as in the RFC 6979 exhibit above.',
    {
      source: COUNTER_ATTACK,
      title: 'The related-nonce program against RFC 6979',
      prediction: 'Success 0. The nonces are pseudorandom functions of the key and message, so no linear relation between two of them is known and both equations keep two unknowns each. Only a guess of d remains, about 1 in 2^256.',
      explanation: 'This is the control. Same curve, same signer interface, same four signatures: only the nonce policy changed. Asking for the same message twice returns the same signature, which gives no new equation.',
    }),
];

export function mountKeyChallenge(parent: HTMLElement, before: Element | null): void {
  const panel = document.createElement('section');
  panel.id = 'attack-challenge';
  panel.className = 'exhibit';
  panel.setAttribute('aria-label', 'Student Attack Challenge');
  parent.insertBefore(panel, before);
  mountStudentWorkspace(panel, {
    exercises: keyExercises,
    heading: 'Attack Challenge: recover the private key from signatures',
    kicker: 'WRITE, PREDICT, TEST',
    intro: 'Write your own key-recovery program in JavaScript. Each game gives it a fresh secp256k1 key and a signer with a nonce policy; it must return the private key. Predict how often it succeeds, then see what the nonce policy changes.',
    rules: 'Each game draws a fresh key pair. Your program may request up to four signatures and returns a private key. A win means d·G equals the public key; the shared runner calls this a forgery-style success rate. A malformed answer, a fifth signature, an exception or a timeout aborts the batch.',
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Recover a key by hand in the Nonce-reuse exhibit above, then write the same algebra as a program.',
        'Predict your program’s success on nonce reuse, run a batch, and compare.',
        'Run the same program on related nonces. Explain why it fails, then write the version that wins.',
        'Run both programs on the RFC 6979 control and explain why neither works.',
      ],
      handIn: 'Submit your programs, predictions, exported JSON, batch history and Wilson intervals, and a paragraph on why “every nonce is different” does not make ECDSA safe.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-ecdsa-forge/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 20,
    maxTrials: 200,
    exportFilename: 'ecdsa-forge-key-recovery-experiment.json',
  });
}
