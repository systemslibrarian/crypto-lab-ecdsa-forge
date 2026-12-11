/**
 * Key-recovery game for the student Challenge (GAME-SEARCH).
 *
 * Each game draws a fresh secp256k1 key pair and a signer with a nonce policy.
 * The program may request up to four signatures on messages of its choice and
 * must return the private key d. The checker is exact: d·G must equal the
 * published public key.
 *
 *   reuse     one random nonce k for every signature (the PS3 failure)
 *   counter   a random first nonce, then k_(i+1) = k_i + 1
 *   rfc6979   deterministic nonces per RFC 6979 (the mitigation)
 */
import type { StudentGame, StudentQuery } from 'crypto-lab-hidden-bit/experiments';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bigIntToBytes, bytesEqual, curveOrder, hashMessage, hex, signWithNonce, type ECDSAKeyPair } from './ecdsa';
import { signDeterministic } from './rfc6979';

export type NoncePolicy = 'reuse' | 'counter' | 'rfc6979';
export const POLICIES: readonly NoncePolicy[] = ['reuse', 'counter', 'rfc6979'];
export const SIGNATURE_LIMIT = 4;
export const MAX_MESSAGE_BYTES = 256;
const CURVE = 'secp256k1' as const;

export interface KeyPlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: KeyPlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

const toBig = (b: Uint8Array): bigint => b.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
const hex64 = (v: bigint): string => v.toString(16).padStart(64, '0');

/** A uniform scalar in [1, n-1], by rejection from 32 random bytes. */
export function sampleScalar(platform: KeyPlatform): bigint {
  const n = curveOrder(CURVE);
  for (;;) {
    const b = platform.randomBytes(32);
    if (!(b instanceof Uint8Array) || b.length !== 32) throw new Error('Random source returned an invalid byte string.');
    const v = toBig(b);
    if (v > 0n && v < n) return v;
  }
}

/** True exactly when d·G is the public key. */
export function keyMatches(candidate: bigint, publicKey: Uint8Array): boolean {
  const n = curveOrder(CURVE);
  if (candidate <= 0n || candidate >= n) return false;
  return bytesEqual(secp256k1.getPublicKey(bigIntToBytes(candidate, 32)), publicKey);
}

function messageBytes(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) throw new TypeError('sign expects a Uint8Array message.');
  if (raw.length < 1 || raw.length > MAX_MESSAGE_BYTES) throw new RangeError(`A message must have 1 to ${MAX_MESSAGE_BYTES} bytes.`);
  return raw.slice();
}

export async function createKeyChallenge(policy: NoncePolicy, platform: KeyPlatform = webPlatform): Promise<StudentGame<Uint8Array>> {
  if (!POLICIES.includes(policy)) throw new TypeError('Unknown construction.');
  const d = sampleScalar(platform);
  const keyPair: ECDSAKeyPair = { privateKey: bigIntToBytes(d, 32), publicKey: secp256k1.getPublicKey(bigIntToBytes(d, 32)), curve: CURVE };
  // Reuse and counter draw one random first nonce; RFC 6979 needs none.
  const firstNonce = policy === 'rfc6979' ? 0n : sampleScalar(platform);
  const transcript: StudentQuery[] = [];
  let used = 0;
  let challengeUsed = false;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const parseResult = (raw: unknown): Uint8Array => {
    checkOpen();
    if (!(raw instanceof Uint8Array) || raw.length !== 32) {
      return fail(new TypeError('recover must return exactly 32 big-endian private-key bytes.'));
    }
    return raw.slice();
  };
  return {
    oracles: Object.freeze({
      challenge: async (raw: unknown) => {
        checkOpen();
        if (raw !== null) return fail(new TypeError('Call challenge(None).'));
        if (challengeUsed) return fail(new Error('This game publishes the challenge exactly once.'));
        challengeUsed = true;
        return { curve: CURVE, n: hex64(curveOrder(CURVE)), publicKey: hex(keyPair.publicKey) };
      },
      sign: async (raw: unknown) => {
        checkOpen();
        let message: Uint8Array;
        let index: number;
        try {
          message = messageBytes(raw);
          if (used >= SIGNATURE_LIMIT) throw new RangeError(`This game signs at most ${SIGNATURE_LIMIT} messages.`);
          index = used;
          used += 1;
        } catch (error) {
          return fail(error);
        }
        pending += 1;
        try {
          const signature = policy === 'rfc6979'
            ? await signDeterministic(message, keyPair)
            : await signWithNonce(message, keyPair, policy === 'reuse' ? firstNonce : firstNonce + BigInt(index));
          const z = await hashMessage(message, CURVE);
          checkOpen();
          const response = { z: hex64(z), r: hex64(signature.r), s: hex64(signature.s) };
          transcript.push({ method: 'sign', input: hex(message).slice(0, 32), output: `r=${response.r.slice(0, 16)}… s=${response.s.slice(0, 16)}…` });
          return response;
        } catch (error) {
          return fail(error);
        } finally {
          pending -= 1;
        }
      },
    }),
    parseResult,
    finish: (answer: Uint8Array) => {
      const candidate = toBig(parseResult(answer));
      if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'));
      closed = true;
      const won = keyMatches(candidate, keyPair.publicKey);
      return {
        won,
        title: won ? 'Private key recovered: d·G matches the public key' : 'Not the private key',
        detail: won ? 'The returned scalar reproduces the published compressed public key.' : 'The returned scalar does not reproduce the published compressed public key.',
        queries: transcript.map((q) => ({ ...q })),
        record: { policy, signatures: used, answerBytes: answer.length },
      };
    },
    dispose: () => { closed = true; },
  };
}
