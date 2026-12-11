import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createKeyChallenge, type NoncePolicy } from './key-challenge';
import { withReading } from './reading';

const HELPERS = `  const big = (h) => BigInt('0x' + h);
  const mod = (a) => ((a % n) + n) % n;
  const inv = (a) => {
    let [r0, r1, t0, t1] = [mod(a), n, 1n, 0n];
    while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [t0, t1] = [t1, t0 - q * t1]; }
    return mod(t0);
  };
  const scalarBytes = (d) => {
    const out = new Uint8Array(32); let v = d;
    for (let i = 31; i >= 0; i--) { out[i] = Number(v & 255n); v >>= 8n; }
    return out;
  };`;

/** Two signatures under one nonce: two equations, two unknowns. */
export const REUSE_ATTACK = `async function recover(oracle) {
  const game = await oracle.challenge(null);
  const n = BigInt('0x' + game.n);
${HELPERS}
  const a = await oracle.sign(new Uint8Array([1]));
  const b = await oracle.sign(new Uint8Array([2]));
  const [z1, r, s1] = [big(a.z), big(a.r), big(a.s)];
  const [z2, s2] = [big(b.z), big(b.s)];
  const k = mod((z1 - z2) * inv(s1 - s2));
  const d = mod((s1 * k - z1) * inv(r));
  return scalarBytes(d);
}`;

export const PYTHON_REUSE_ATTACK = `def recover(oracle) -> bytes:
    game = oracle.challenge(None)
    n = int(game["n"], 16)
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r, s1 = (int(first[name], 16) for name in ("z", "r", "s"))
    z2, s2 = (int(second[name], 16) for name in ("z", "s"))
    k = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    d = ((s1 * k - z1) * pow(r, -1, n)) % n
    return d.to_bytes(32, "big")
`;

/** Two signatures whose nonces differ by a known step: k2 = k1 + 1. */
export const COUNTER_ATTACK = `async function recover(oracle) {
  const game = await oracle.challenge(null);
  const n = BigInt('0x' + game.n);
${HELPERS}
  const a = await oracle.sign(new Uint8Array([1]));
  const b = await oracle.sign(new Uint8Array([2]));
  const [z1, r1, s1] = [big(a.z), big(a.r), big(a.s)];
  const [z2, r2, s2] = [big(b.z), big(b.r), big(b.s)];
  const d = mod((s1 * z2 - s2 * z1 - s1 * s2) * inv(s2 * r1 - s1 * r2));
  return scalarBytes(d);
}`;

export const PYTHON_COUNTER_ATTACK = `def recover(oracle) -> bytes:
    game = oracle.challenge(None)
    n = int(game["n"], 16)
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r1, s1 = (int(first[name], 16) for name in ("z", "r", "s"))
    z2, r2, s2 = (int(second[name], 16) for name in ("z", "r", "s"))
    numerator = s1 * z2 - s2 * z1 - s1 * s2
    denominator = (s2 * r1 - s1 * r2) % n
    d = (numerator * pow(denominator, -1, n)) % n
    return d.to_bytes(32, "big")
`;

const starter = `async function recover(oracle) {
  const game = await oracle.challenge(null);
  const signature = await oracle.sign(new Uint8Array([1]));
  void game; void signature;
  return new Uint8Array(32);
}`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    # One query publishes the curve, its order and the compressed public key.
    game = oracle.challenge(None)
    # You may request at most four signatures on messages of 1 to 256 bytes.
    signature = oracle.sign(bytes([1]))
    # TODO: use the public transcript to recover the private scalar.
    _ = game, signature
    return bytes(32)
`;

const apiHint = 'async function recover(oracle) returns exactly 32 big-endian private-scalar bytes. await oracle.challenge(null) returns { curve, n, publicKey }; await oracle.sign(Uint8Array) returns { z, r, s }, at most four times.';
const pythonApiHint = 'def recover(oracle) -> bytes returns exactly 32 big-endian bytes. oracle.challenge(None) returns {"curve": str, "n": hex str, "publicKey": hex str}; oracle.sign(bytes) returns {"z": hex str, "r": hex str, "s": hex str}, at most four times.';

function exercise(
  id: string,
  policy: NoncePolicy,
  label: string,
  description: string,
  prediction: string,
  explanation: string,
  workedSource: string,
  pythonSource: string,
): StudentExercise<Uint8Array> {
  return {
    id,
    label,
    description,
    apiHint,
    inputHint: 'Each trial draws a fresh secp256k1 key pair. The program sees only the public key, the group order and up to four signatures on messages it chooses.',
    metric: {
      kind: 'recovery',
      explanation: 'Each trial samples a fresh key and nonce-policy state. Success requires the returned scalar to reproduce the published compressed public key exactly.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Choose signature messages, observe their public hashes and signatures, and return the private scalar as exactly thirty-two big-endian bytes.',
      budget: 'One challenge query and at most four awaited signature queries are available per trial. The private key, nonce state and random state remain hidden.',
      predict: prediction,
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: workedSource,
      pythonSource,
      title: policy === 'reuse' ? 'Subtract the two signing equations' : 'Eliminate the known nonce step',
      prediction,
      explanation,
    },
    createGame: () => createKeyChallenge(policy),
  };
}

export const keyExercises: readonly StudentExercise<Uint8Array>[] = [
  exercise(
    'ecdsa-reuse',
    'reuse',
    'Nonce reuse: one random k for every signature',
    'The signer drew one random nonce and signs everything with it, the failure behind the 2010 PS3 key recovery.',
    'Success 1. Both signatures share r, so subtracting them leaves k = (z1 − z2)/(s1 − s2) and then d = (s1·k − z1)/r. It fails only if s1 = s2, a chance of about 1 in 2^256.',
    'This is the same algebra as the Nonce-reuse exhibit above, now written by you and run on a key you never see. The answer is checked by computing d·G, not by comparing to a stored value.',
    REUSE_ATTACK,
    PYTHON_REUSE_ATTACK,
  ),
  exercise(
    'ecdsa-counter',
    'counter',
    'Related nonces: k, then k + 1, k + 2, …',
    'Every nonce is different, but each is the previous one plus one. No r repeats, so a reuse check would pass.',
    'Success 1. The two equations s1·k = z1 + r1·d and s2·(k + 1) = z2 + r2·d are still linear in k and d, so d = (s1·z2 − s2·z1 − s1·s2)/(s2·r1 − s1·r2). The reuse program scores 0 here, because its r values no longer match.',
    'Distinct nonces are not enough: any nonce related to another by a known step leaks the key the same way. This is the case the README cites from ePrint 2025/705.',
    COUNTER_ATTACK,
    PYTHON_COUNTER_ATTACK,
  ),
  exercise(
    'ecdsa-rfc6979',
    'rfc6979',
    'Control: RFC 6979 deterministic nonces',
    'Each nonce is derived from the private key and the message hash with HMAC-DRBG, as in the RFC 6979 exhibit above.',
    'Success 0. The nonces are pseudorandom functions of the key and message, so no linear relation between two of them is known and both equations keep two unknowns each. Only a guess of d remains, about 1 in 2^256.',
    'This is the control. Same curve, same signer interface, same four signatures: only the nonce policy changed. Asking for the same message twice returns the same signature, which gives no new equation.',
    COUNTER_ATTACK,
    PYTHON_COUNTER_ATTACK,
  ),
];

export function mountKeyChallenge(parent: HTMLElement): void {
  const panel = parent.querySelector<HTMLElement>('#challenge');
  if (!panel) throw new Error('The Challenge section is missing.');
  mountStudentWorkspace(panel, {
    exercises: keyExercises,
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python key-recovery attack and measure when the signer’s nonce policy exposes its private scalar.',
    intro: 'Turn the nonce algebra into your own attack against a fresh signing key. You choose the messages and receive only public signature data. Comparing reused, predictably related, and deterministically generated nonces shows which policy gives your program enough equations to recover the key.',
    rules: 'Each independent trial draws a fresh secp256k1 key pair. Your program may request the public challenge once and at most four signatures on messages of one to 256 bytes, then must return exactly 32 big-endian private-scalar bytes. It succeeds only when that scalar reproduces the published compressed public key; a malformed call, wrong type, exception or timeout aborts the batch.',
    runtimeHint: 'Every game gets a fresh Python namespace, key pair and nonce-policy state. Python runs in a dedicated worker with an external deadline; a timeout terminates that worker, and a later Run starts clean.',
    traceHint: 'The transcript records bounded summaries of chosen messages and public signatures. It never exports the private scalar, nonce state or random state.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Recover a key by hand in the nonce-reuse exhibit, then write the same algebra in Python.',
        'Predict success under exact reuse and compare it with a fresh measured batch.',
        'Run the reuse program on related nonces, then load the program that eliminates the known step.',
        'Run both approaches against the RFC 6979 control and explain which unknown relation is missing.',
      ],
      handIn: 'Submit your Python programs, predictions, batch history and Wilson intervals, plus a paragraph on why every nonce being different does not by itself make ECDSA safe.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-ecdsa-forge/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 20,
    maxTrials: 200,
    pythonKit: { href: 'ecdsa-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ecdsa-forge-key-recovery-experiment.json',
  });
}
