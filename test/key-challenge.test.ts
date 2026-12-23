import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bigIntToBytes, curveOrder, hashMessage, verify } from '../src/ecdsa';
import { signDeterministic } from '../src/rfc6979';
import { createKeyChallenge, keyMatches, sampleScalar, SIGNATURE_LIMIT, type KeyPlatform, type NoncePolicy } from '../src/key-challenge';
import { COUNTER_ATTACK, keyExercises, PYTHON_COUNTER_ATTACK, PYTHON_REUSE_ATTACK, PYTHON_STARTER, REUSE_ATTACK } from '../src/student-challenge';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function seeded(seed: number): KeyPlatform {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) & 0xff;
  };
  return { randomBytes: (n) => Uint8Array.from({ length: n }, next) };
}

/** A platform that hands out the given 32-byte blocks in order. */
function scripted(...blocks: Uint8Array[]): KeyPlatform {
  return { randomBytes: () => { const b = blocks.shift(); if (!b) throw new Error('script exhausted'); return b; } };
}

const big = (h: string) => BigInt('0x' + h);
const pub = (d: bigint) => secp256k1.getPublicKey(bigIntToBytes(d, 32));
const compile = (src: string) => new Function(`${src}\nreturn recover;`)() as (o: unknown) => Promise<Uint8Array>;

async function play(policy: NoncePolicy, src: string, seed: number): Promise<boolean> {
  const game = await createKeyChallenge(policy, seeded(seed));
  const answer = await compile(src)(game.oracles);
  return game.finish(game.parseResult(answer)).won;
}

describe('key-recovery challenger', () => {
  it('samples d uniformly from [1, n-1] by rejection', () => {
    expect(curveOrder('secp256k1')).toBe(N);
    const d = sampleScalar(scripted(bigIntToBytes(N, 32), new Uint8Array(32), bigIntToBytes(7n, 32)));
    expect(d).toBe(7n);
  });

  it('reproduces the shared browser/Python oracle fixtures, including multi-block messages', async () => {
    const fixtures = JSON.parse(readFileSync('python/fixtures/oracle-fixtures.json', 'utf8')) as {
      cases: {
        policy: NoncePolicy;
        private_key_hex: string;
        first_nonce_hex: string | null;
        messages_hex: string[];
        challenge: { curve: string; n: string; publicKey: string };
        signatures: { z: string; r: string; s: string }[];
      }[];
    };
    for (const fixture of fixtures.cases) {
      const blocks = [bigIntToBytes(big(fixture.private_key_hex), 32)];
      if (fixture.first_nonce_hex) blocks.push(bigIntToBytes(big(fixture.first_nonce_hex), 32));
      const game = await createKeyChallenge(fixture.policy, scripted(...blocks));
      expect(await game.oracles.challenge(null), fixture.policy).toEqual(fixture.challenge);
      const observed = [] as unknown[];
      for (const message of fixture.messages_hex) {
        expect(message.length / 2).toBeGreaterThan(64);
        observed.push(await game.oracles.sign(Uint8Array.from(Buffer.from(message, 'hex'))));
      }
      expect(observed, fixture.policy).toEqual(fixture.signatures);
    }
  });

  it('accepts exactly the private key, checked through d·G', () => {
    const d = 0x1234567890abcdefn;
    expect(keyMatches(d, pub(d))).toBe(true);
    expect(keyMatches(d + 1n, pub(d))).toBe(false);
    expect(keyMatches(d + N, pub(d))).toBe(false);
    expect(keyMatches(N - d, pub(d))).toBe(false); // same x, opposite y
    expect(keyMatches(0n, pub(0x1n))).toBe(false);
  });

  it('reuse signs with one nonce: every r is equal and every signature verifies', async () => {
    const game = await createKeyChallenge('reuse', seeded(1));
    const info = await game.oracles.challenge(null) as { publicKey: string; n: string };
    expect(big(info.n)).toBe(N);
    const sigs = [] as { z: string; r: string; s: string }[];
    for (let i = 0; i < SIGNATURE_LIMIT; i++) sigs.push(await game.oracles.sign(new Uint8Array([i + 1])) as never);
    expect(new Set(sigs.map((x) => x.r)).size).toBe(1);
    const publicKey = Uint8Array.from(info.publicKey.match(/../g)!, (h) => parseInt(h, 16));
    for (let i = 0; i < sigs.length; i++) {
      expect(big(sigs[i].z)).toBe(await hashMessage(new Uint8Array([i + 1]), 'secp256k1'));
      expect(await verify(new Uint8Array([i + 1]), { r: big(sigs[i].r), s: big(sigs[i].s), curve: 'secp256k1' }, publicKey, 'secp256k1')).toBe(true);
    }
  });

  it('counter steps the nonce by exactly one per signature', async () => {
    const game = await createKeyChallenge('counter', seeded(2));
    const a = await game.oracles.sign(new Uint8Array([1])) as { z: string; r: string; s: string };
    const b = await game.oracles.sign(new Uint8Array([2])) as { z: string; r: string; s: string };
    expect(a.r).not.toBe(b.r);
    const d = sampleScalar(seeded(2));
    const m = (x: bigint) => ((x % N) + N) % N;
    const kOf = (sig: { z: string; r: string; s: string }) => {
      const s = big(sig.s); let [r0, r1, t0, t1] = [s, N, 1n, 0n];
      while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [t0, t1] = [t1, t0 - q * t1]; }
      return m(m(t0) * (big(sig.z) + big(sig.r) * d));
    };
    expect(m(kOf(b) - kOf(a))).toBe(1n);
  });

  it('rfc6979 returns the RFC 6979 signature of the lab’s own signer', async () => {
    const game = await createKeyChallenge('rfc6979', seeded(3));
    const sig = await game.oracles.sign(new Uint8Array([9, 9])) as { r: string; s: string };
    const d = sampleScalar(seeded(3));
    const expected = await signDeterministic(new Uint8Array([9, 9]), { privateKey: bigIntToBytes(d, 32), publicKey: pub(d), curve: 'secp256k1' });
    expect(big(sig.r)).toBe(expected.r);
    expect(big(sig.s)).toBe(expected.s);
  });

  it('refuses a fifth signature and stays failed', async () => {
    const game = await createKeyChallenge('reuse', seeded(4));
    for (let i = 0; i < SIGNATURE_LIMIT; i++) await game.oracles.sign(new Uint8Array([i + 1]));
    await expect(game.oracles.sign(new Uint8Array([9]))).rejects.toThrow(`This game signs at most ${SIGNATURE_LIMIT} messages.`);
    await expect(game.oracles.challenge(null)).rejects.toThrow(`This game signs at most ${SIGNATURE_LIMIT} messages.`);
  });

  it('rejects malformed requests and answers with exact messages', async () => {
    for (const bad of [new Uint8Array(0), new Uint8Array(257), 'text', [1]]) {
      const game = await createKeyChallenge('counter', seeded(5));
      await expect(game.oracles.sign(bad)).rejects.toThrow();
    }
    const g2 = await createKeyChallenge('counter', seeded(5));
    await expect(g2.oracles.challenge(1)).rejects.toThrow('Call challenge(None).');
    for (const bad of [new Uint8Array(), new Uint8Array(31), new Uint8Array(33), 'bytes', 12]) {
      const g = await createKeyChallenge('reuse', seeded(6));
      expect(() => g.parseResult(bad)).toThrow('recover must return exactly 32 big-endian private-key bytes.');
    }
  });

  it('accepts messages of 1 and 256 bytes and names each refused message', async () => {
    for (const size of [1, 256]) {
      const game = await createKeyChallenge('reuse', seeded(10 + size));
      const signed = await game.oracles.sign(new Uint8Array(size).fill(7)).then(() => true, () => false);
      expect(signed, `${size}-byte message`).toBe(true);
    }
    for (const [bad, message] of [
      [new Uint8Array(0), 'A message must have 1 to 256 bytes.'],
      [new Uint8Array(257), 'A message must have 1 to 256 bytes.'],
      ['text', 'sign expects bytes.'],
      [[1, 2], 'sign expects bytes.'],
    ] as const) {
      const game = await createKeyChallenge('counter', seeded(11));
      await expect(game.oracles.sign(bad)).rejects.toThrow(message);
    }
    const game = await createKeyChallenge('counter', seeded(12));
    await expect(game.oracles.challenge([])).rejects.toThrow('Call challenge(None).');
  });

  it('a caught oracle error still ends the game: even the right key is not scored', async () => {
    const d = 0x1d1d1d1dn;
    const game = await createKeyChallenge('reuse', scripted(bigIntToBytes(d, 32), bigIntToBytes(0x1212n, 32)));
    await game.oracles.challenge(null);
    await expect(game.oracles.challenge(null)).rejects.toThrow('exactly once');
    expect(() => game.finish(bigIntToBytes(d, 32))).toThrow('This game publishes the challenge exactly once.');
    const fresh = await createKeyChallenge('reuse', scripted(bigIntToBytes(d, 32), bigIntToBytes(0x1212n, 32)));
    expect(fresh.finish(fresh.parseResult(bigIntToBytes(d, 32))).won).toBe(true);
  });

  it('publishes the public challenge exactly once and keeps the failure sticky', async () => {
    const game = await createKeyChallenge('reuse', seeded(61));
    await game.oracles.challenge(null);
    await expect(game.oracles.challenge(null)).rejects.toThrow('exactly once');
    await expect(game.oracles.sign(new Uint8Array([1]))).rejects.toThrow('exactly once');
  });

  it('does not score an answer while a signature is outstanding, and closes after finish', async () => {
    const game = await createKeyChallenge('reuse', seeded(7));
    const inflight = game.oracles.sign(new Uint8Array([1]));
    expect(() => game.finish(bigIntToBytes(1n, 32))).toThrow('Await every oracle query before returning an answer.');
    await expect(inflight).rejects.toThrow('Await every oracle query before returning an answer.');
    const g2 = await createKeyChallenge('reuse', seeded(8));
    g2.finish(bigIntToBytes(1n, 32));
    await expect(g2.oracles.sign(new Uint8Array([1]))).rejects.toThrow('This game is already closed.');
  });

  it('does not export the private scalar, nonce state or random state', async () => {
    const game = await createKeyChallenge('reuse', seeded(62));
    const outcome = game.finish(bigIntToBytes(1n, 32));
    const serialized = JSON.stringify({ detail: outcome.detail, record: outcome.record });
    expect(serialized).not.toContain('private');
    expect(serialized).not.toContain('nonce');
    expect(serialized).not.toContain('random');
    expect(outcome.record).toEqual({ policy: 'reuse', signatures: 0, answerBytes: 32 });
  });

  it('presents the same shape and the same errors in every policy', async () => {
    const shapes = [] as string[];
    for (const p of ['reuse', 'counter', 'rfc6979'] as const) {
      const g = await createKeyChallenge(p, seeded(9));
      const info = await g.oracles.challenge(null) as Record<string, string>;
      const sig = await g.oracles.sign(new Uint8Array([1])) as Record<string, string>;
      shapes.push(JSON.stringify([Object.keys(info), info.curve, info.n, info.publicKey.length, Object.keys(sig), Object.values(sig).map((v) => v.length)]));
    }
    expect(new Set(shapes).size).toBe(1);
  });
});

describe('panel text and take-home kit', () => {
  it('the Python starter and worked programs on the page are the kit files', () => {
    expect(PYTHON_STARTER).toBe(readFileSync('python/starters/recover.py', 'utf8'));
    expect(PYTHON_REUSE_ATTACK).toBe(readFileSync('python/solutions/reuse.py', 'utf8'));
    expect(PYTHON_COUNTER_ATTACK).toBe(readFileSync('python/solutions/counter.py', 'utf8'));
    expect(keyExercises.map((e) => e.worked?.pythonSource)).toEqual([PYTHON_REUSE_ATTACK, PYTHON_COUNTER_ATTACK, PYTHON_COUNTER_ATTACK]);
    expect(PYTHON_STARTER).toContain('# TODO');
  });

  it('the card asks a question before the run and keeps the worked algebra in the solution', () => {
    for (const exercise of keyExercises) {
      const predict = exercise.card!.predict;
      expect(predict, exercise.id).toMatch(/\?$/);
      expect(predict, exercise.id).not.toMatch(/[=/%]|[Ss]uccess/);
      expect(exercise.worked!.prediction, exercise.id).toMatch(/^Predicted success rate: (100|0)%\./);
    }
  });
});

describe('games made by the page', () => {
  it('draws a fresh key and fresh nonces from crypto.getRandomValues in every game', async () => {
    const spy = vi.spyOn(globalThis.crypto, 'getRandomValues');
    try {
      const keys = new Set<string>();
      const firstR = new Set<string>();
      for (let i = 0; i < 3; i++) {
        const game = await createKeyChallenge('counter');
        keys.add((await game.oracles.challenge(null) as { publicKey: string }).publicKey);
        firstR.add((await game.oracles.sign(new Uint8Array([1])) as { r: string }).r);
      }
      expect(keys.size).toBe(3);
      expect(firstR.size).toBe(3);
      // One key and one first nonce per game, each from 32 crypto-random bytes.
      expect(spy.mock.calls.length).toBeGreaterThanOrEqual(6);
    } finally {
      spy.mockRestore();
    }
  });

  it('each exercise plays its own nonce policy', async () => {
    expect(keyExercises.map((e) => e.id)).toEqual(['ecdsa-reuse', 'ecdsa-counter', 'ecdsa-rfc6979']);
    const [reuse, counter, control] = keyExercises;
    const run = async (exercise: (typeof keyExercises)[number], src: string): Promise<boolean> => {
      const game = await exercise.createGame();
      const answer = await compile(src)(game.oracles);
      return (await game.finish(game.parseResult(answer))).won;
    };
    expect(await run(reuse, REUSE_ATTACK)).toBe(true);
    expect(await run(counter, COUNTER_ATTACK)).toBe(true);
    expect(await run(counter, REUSE_ATTACK)).toBe(false);
    expect(await run(control, COUNTER_ATTACK)).toBe(false);
    expect(await run(control, REUSE_ATTACK)).toBe(false);
    const game = await control.createGame();
    const first = await game.oracles.sign(new Uint8Array([5])) as { r: string };
    const again = await game.oracles.sign(new Uint8Array([5])) as { r: string };
    const other = await game.oracles.sign(new Uint8Array([6])) as { r: string };
    expect(again, 'RFC 6979: the same message gives the same signature').toEqual(first);
    expect(other.r, 'RFC 6979: another message gives another nonce').not.toBe(first.r);
  });
});

describe('worked programs', () => {
  it('reuse algebra recovers every key under nonce reuse', async () => {
    for (let seed = 100; seed < 110; seed++) expect(await play('reuse', REUSE_ATTACK, seed)).toBe(true);
  });
  it('related-nonce algebra recovers every key under a +1 counter', async () => {
    for (let seed = 200; seed < 210; seed++) expect(await play('counter', COUNTER_ATTACK, seed)).toBe(true);
  });
  it('the reuse program loses every game under a counter', async () => {
    for (let seed = 300; seed < 305; seed++) expect(await play('counter', REUSE_ATTACK, seed)).toBe(false);
  });
  it('neither program recovers a key under RFC 6979', async () => {
    for (let seed = 400; seed < 405; seed++) {
      expect(await play('rfc6979', COUNTER_ATTACK, seed)).toBe(false);
      expect(await play('rfc6979', REUSE_ATTACK, seed)).toBe(false);
    }
  });
});
