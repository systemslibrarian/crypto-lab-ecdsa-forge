import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { HINTS } from './challenge-hints';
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
    # Sign two different messages. The signer uses the same nonce k for both,
    # so both signatures have the same r.
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r, s1 = (int(first[name], 16) for name in ("z", "r", "s"))
    z2, s2 = (int(second[name], 16) for name in ("z", "s"))
    # s1*k = z1 + r*d and s2*k = z2 + r*d. Subtract: (s1 - s2)*k = z1 - z2 (mod n).
    k = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    # Put k back into the first equation and solve for d.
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
    # The second nonce is the first one plus 1: k and k + 1.
    first = oracle.sign(bytes([1]))
    second = oracle.sign(bytes([2]))
    z1, r1, s1 = (int(first[name], 16) for name in ("z", "r", "s"))
    z2, r2, s2 = (int(second[name], 16) for name in ("z", "r", "s"))
    # s1*k = z1 + r1*d and s2*(k + 1) = z2 + r2*d: two linear equations in k and d.
    # Multiply the first by s2, the second by s1, and subtract to remove k:
    # (s2*r1 - s1*r2)*d = s1*z2 - s2*z1 - s1*s2 (mod n).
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
    # Call this once. "n" (the group order) and "publicKey" arrive as hex text.
    game = oracle.challenge(None)
    n = int(game["n"], 16)
    # Call sign at most four times, each time on a message of 1 to 256 bytes.
    # "z" (the hash of the message), "r" and "s" arrive as hex text.
    signature = oracle.sign(bytes([1]))
    z, r, s = (int(signature[name], 16) for name in ("z", "r", "s"))
    # TODO: use the signatures to work out the private key d (a number from 1 to n - 1).
    d = 0
    # Return d as exactly 32 bytes, most significant byte first.
    return d.to_bytes(32, "big")
`;

const apiHint = 'async function recover(oracle) returns exactly 32 big-endian private-scalar bytes. await oracle.challenge(null) returns { curve, n, publicKey }; await oracle.sign(Uint8Array) returns { z, r, s }, at most four times.';
const pythonApiHint = 'def recover(oracle) -> bytes must return exactly 32 bytes, big-endian. oracle.challenge(None) returns {"curve": str, "n": hex str, "publicKey": hex str}, once. oracle.sign(bytes) returns {"z": hex str, "r": hex str, "s": hex str}, at most four times. Do not name a helper function forge or adversary: the runner would call it instead of recover.';

function exercise(
  id: keyof typeof HINTS,
  policy: NoncePolicy,
  label: string,
  description: string,
  question: string,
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
    inputHint: 'Each trial makes a fresh secp256k1 key pair. Your program sees only the public key, the group order n and up to four signatures on messages it chooses. In each signature, z is the hash of the message as a number; the exhibits above call it e.',
    metric: {
      kind: 'recovery',
      explanation: 'Each trial makes a fresh key pair and fresh nonces. A trial is a win only when the returned number d gives exactly the published public key: d·G must equal it.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Choose up to four messages and get their signatures (z, r, s). Return the private key d as exactly 32 bytes, big-endian (most significant byte first).',
      budget: 'One challenge call and at most four sign calls in each trial. The private key, the nonces and the random generator stay hidden.',
      predict: question,
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: workedSource,
      pythonSource,
      title: policy === 'reuse' ? 'Subtract the two signing equations' : policy === 'counter' ? 'Eliminate the known nonce step' : 'The related-nonce program against RFC 6979 nonces',
      prediction,
      explanation,
    },
    hints: HINTS[id],
    createGame: () => createKeyChallenge(policy),
  };
}

export const keyExercises: readonly StudentExercise<Uint8Array>[] = [
  exercise(
    'ecdsa-reuse',
    'reuse',
    'Nonce reuse: one random k for every signature',
    'The signer draws one random nonce k and signs every message with it. A fixed nonce is the mistake behind the 2010 PS3 key recovery.',
    'What share of the games can a correct program win here? How many signatures does it need, and what do those signatures have in common?',
    'Predicted success rate: 100%. Both signatures share r, so subtracting them leaves k = (z1 − z2)/(s1 − s2) and then d = (s1·k − z1)/r. It would fail only if s1 = s2, and that happens only when the two messages have the same hash, so sign two different messages.',
    'This is the same algebra as the Nonce-Reuse Attack exhibit above, now written by you and run on a key you never see. The answer is checked by computing d·G, not by comparing it with a stored value.',
    REUSE_ATTACK,
    PYTHON_REUSE_ATTACK,
  ),
  exercise(
    'ecdsa-counter',
    'counter',
    'Related nonces: k, then k + 1, k + 2, …',
    'Every nonce is different, but each one is the previous nonce plus 1. No r value repeats, so a check for repeated r values finds nothing.',
    'Does your nonce-reuse program still win here? If not, how can you use the fact that the second nonce is the first one plus 1?',
    'Predicted success rate: 100%. The two equations s1·k = z1 + r1·d and s2·(k + 1) = z2 + r2·d are still linear in k and d, so d = (s1·z2 − s2·z1 − s1·s2)/(s2·r1 − s1·r2). The nonce-reuse program wins 0% here, because the two signatures no longer share one r.',
    'Different nonces are not enough: a nonce that is linked to another one by a known step leaks the key in the same way. This is the affine case k2 = a·k1 + b from the Nonce-Reuse Attack exhibit, with a = 1 and b = 1 (Gilchrist, Buchanan and Finlow-Bates, ePrint 2025/705).',
    COUNTER_ATTACK,
    PYTHON_COUNTER_ATTACK,
  ),
  exercise(
    'ecdsa-rfc6979',
    'rfc6979',
    'Control: RFC 6979 deterministic nonces',
    'Each nonce is made from the private key and the message hash with HMAC-SHA-256, as in the RFC 6979 Deterministic Nonces exhibit above.',
    'Can any program that sees these four signatures do better than guessing d? Why, or why not?',
    'Predicted success rate: 0%. Each new signature gives one more equation but also one more unknown nonce: four signatures give four equations in five unknowns (k1, k2, k3, k4 and d), and no relation between the nonces is known. Signing the same message twice returns the same signature, so it gives no new equation. No known method finds d from this data in a few seconds; a random guess of d is right about once in 2^256 games.',
    'This is the control. Same curve, same signer, same four signatures: only the way the nonce is made has changed. The program below is the related-nonce program, and here it loses every game.',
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
    goal: 'Write a Python program that finds an ECDSA private key from signatures, and measure which way of making nonces lets it succeed.',
    intro: 'The Nonce-Reuse Attack exhibit above finds a private key from two equations. Here you write that algebra yourself, against a new key in every game. Your program chooses the messages and sees only public data: the public key and the signatures. You try three signers: one reuses its nonce, one adds 1 to its nonce each time, and one makes its nonces with RFC 6979.',
    rules: 'Each trial makes a fresh secp256k1 key pair. Your program may call challenge(None) once and sign(message) at most four times, with messages of 1 to 256 bytes. It must return the private key d as exactly 32 bytes, big-endian. It wins only when d·G equals the published public key. A broken rule, a wrong type, an exception or a game over the time limit stops the batch, even when your program catches the error.',
    runtimeHint: 'Each game runs your program again from the start, with a fresh key pair and fresh nonces. A game may take at most 4 seconds; after that the Python worker is stopped, and the next Run starts it again.',
    traceHint: 'After a game, the list below shows the start of each message you signed and of each signature. It never shows the private key or the nonces.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Recover a key by hand in the Nonce-Reuse Attack exhibit, then write the same algebra in Python.',
        'Predict the success rate under nonce reuse, then compare it with a batch that you run.',
        'Run your nonce-reuse program on related nonces. Then write, or load, a program that removes the known step of 1.',
        'Run both programs against the RFC 6979 control and explain which relation between the nonces is missing.',
      ],
      handIn: 'Hand in your Python programs, your predictions, your batch results with their Wilson intervals, and one paragraph on why "every nonce is different" does not by itself make ECDSA safe.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-ecdsa-forge/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 20,
    maxTrials: 200,
    pythonKit: { href: 'ecdsa-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ecdsa-forge-key-recovery-experiment.json',
  });
}
