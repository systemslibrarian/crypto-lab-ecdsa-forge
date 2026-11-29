import {
  type CurveName,
  curveOrder,
  InvalidSignatureNonceError,
  privateKeyToBigInt,
  signWithNonce,
  type ECDSAKeyPair,
  type ECDSASignature,
} from './ecdsa';

export interface NonceCandidateSource {
  next(): Promise<bigint>;
}

export type SignAttempt = (
  message: Uint8Array,
  keyPair: ECDSAKeyPair,
  nonce: bigint,
) => Promise<ECDSASignature>;

export interface DeterministicSigningOptions {
  nonceCandidates?: NonceCandidateSource;
  signAttempt?: SignAttempt;
}

const HLEN = 32;
const RLEN = 32;

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const b of bytes) {
    out = (out << 8n) | BigInt(b);
  }
  return out;
}

function intToBytes(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function mod(a: bigint, n: bigint): bigint {
  const x = a % n;
  return x >= 0n ? x : x + n;
}

function bitLength(value: bigint): number {
  return value.toString(2).length;
}

function bits2int(input: Uint8Array, qlen: number): bigint {
  const v = bytesToBigInt(input);
  const blen = input.length * 8;
  if (blen > qlen) {
    return v >> BigInt(blen - qlen);
  }
  return v;
}

function bits2octets(input: Uint8Array, q: bigint): Uint8Array {
  const qlen = bitLength(q);
  const z1 = bits2int(input, qlen);
  const z2 = mod(z1, q);
  return intToBytes(z2, RLEN);
}

async function sha256(input: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', input as unknown as BufferSource);
  return new Uint8Array(digest);
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key as unknown as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, data as unknown as BufferSource);
  return new Uint8Array(sig);
}

/**
 * Instantiate the RFC 6979 Section 3.2 HMAC_DRBG state from a SHA-256 digest.
 * Each later next() call performs the specified rejection transition first,
 * so callers can continue after an out-of-range candidate or an ECDSA-invalid
 * candidate that produces r=0 or s=0.
 */
export async function createDeterministicNonceSourceFromDigest(
  privateKey: Uint8Array,
  digest: Uint8Array,
  curve: CurveName,
): Promise<NonceCandidateSource> {
  if (digest.length !== HLEN) {
    throw new Error('RFC 6979 SHA-256 input digest must be 32 bytes');
  }

  const q = curveOrder(curve);
  const qlen = bitLength(q);
  const x = intToBytes(privateKeyToBigInt(privateKey), RLEN);
  const h1octets = bits2octets(digest, q);

  let v: Uint8Array<ArrayBufferLike> = new Uint8Array(HLEN).fill(0x01);
  let k: Uint8Array<ArrayBufferLike> = new Uint8Array(HLEN).fill(0x00);

  k = await hmacSha256(k, concatBytes(v, new Uint8Array([0x00]), x, h1octets));
  v = await hmacSha256(k, v);
  k = await hmacSha256(k, concatBytes(v, new Uint8Array([0x01]), x, h1octets));
  v = await hmacSha256(k, v);

  let generatedCandidate = false;

  return {
    async next(): Promise<bigint> {
      while (true) {
        if (generatedCandidate) {
          k = await hmacSha256(k, concatBytes(v, new Uint8Array([0x00])));
          v = await hmacSha256(k, v);
        }

        let t: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
        while (t.length * 8 < qlen) {
          v = await hmacSha256(k, v);
          t = concatBytes(t, v);
        }

        const nonce = bits2int(t, qlen);
        generatedCandidate = true;
        if (nonce > 0n && nonce < q) {
          return nonce;
        }
      }
    },
  };
}

export async function deterministicNonceFromDigest(
  privateKey: Uint8Array,
  digest: Uint8Array,
  curve: CurveName,
): Promise<bigint> {
  const source = await createDeterministicNonceSourceFromDigest(privateKey, digest, curve);
  return source.next();
}

/**
 * Generate a deterministic nonce k per RFC 6979 Section 3.2.
 *
 * Uses HMAC-SHA-256 with the private key and message hash as inputs.
 * Same (d, m) always produces same k. Different messages -> different k.
 * No RNG required.
 */
export async function deterministicNonce(
  privateKey: Uint8Array,
  message: Uint8Array,
  curve: CurveName,
): Promise<bigint> {
  const h1 = await sha256(message);
  return deterministicNonceFromDigest(privateKey, h1, curve);
}

/**
 * Sign with RFC 6979 deterministic nonce.
 * Reproducible: signing same (d, m) twice -> identical signatures.
 */
export async function signDeterministic(
  message: Uint8Array,
  keyPair: ECDSAKeyPair,
  options: DeterministicSigningOptions = {},
): Promise<ECDSASignature> {
  let nonceCandidates = options.nonceCandidates;
  if (!nonceCandidates) {
    const digest = await sha256(message);
    nonceCandidates = await createDeterministicNonceSourceFromDigest(
      keyPair.privateKey,
      digest,
      keyPair.curve,
    );
  }
  const signAttempt = options.signAttempt ?? signWithNonce;

  while (true) {
    const nonce = await nonceCandidates.next();
    try {
      return await signAttempt(message, keyPair, nonce);
    } catch (error) {
      if (!(error instanceof InvalidSignatureNonceError)) throw error;
      // RFC 6979 §3.2 step h continues the same HMAC_DRBG state when a
      // candidate is unsuitable. Verified erratum EID 3812 restores the
      // missing s=0 retry. FIPS 186-5 deterministic ECDSA instead specifies
      // failure for r=0 or s=0; this function implements the RFC behavior.
    }
  }
}
