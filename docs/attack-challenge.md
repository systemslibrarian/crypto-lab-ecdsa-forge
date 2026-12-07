# Attack Challenge: recover an ECDSA private key from signatures

Worksheet for instructors and students. The challenge is the **Attack Challenge**
section of the live page, above the reference. It runs in the shared Crypto Lab
student runner (`crypto-lab-hidden-bit`), pinned at a reviewed commit.

## The game

This is a key-search game, not a guessing game.

1. Each game draws a fresh secp256k1 key pair, with d uniform in [1, n − 1].
2. The program calls `challenge(null)` and receives the curve name, n and the
   compressed public key.
3. It may call `sign(bytes)` up to four times. Each call returns the hash z
   that ECDSA signs, and the signature (r, s).
4. It returns a private key as lowercase hex.
5. **It wins if d·G equals the public key.** The answer is checked by scalar
   multiplication, not by comparing against a stored value.

| Exercise | Nonce policy |
|---|---|
| Nonce reuse | one random k for every signature (the PS3 failure) |
| Related nonces | a random first k, then k + 1, k + 2, … |
| Control | RFC 6979 deterministic nonces, from this lab's own signer |

## Predictions, worked out before the code

| Program | Exercise | Predicted success |
|---|---|---|
| Reuse algebra: k = (z1 − z2)/(s1 − s2), d = (s1·k − z1)/r | Nonce reuse | 1 (fails only if s1 = s2, about 2^−256) |
| Same program | Related nonces | 0: the r values differ, so the subtraction no longer cancels k |
| Related-nonce algebra: d = (s1·z2 − s2·z1 − s1·s2)/(s2·r1 − s1·r2) | Related nonces | 1 |
| Either program | RFC 6979 | 0: no known relation between nonces, so only a guess of d remains |

The related-nonce case is the one the README cites from ePrint 2025/705: two
different nonces related by a known step leak the key just as surely as one
repeated nonce.

## How the checker is tested

`test/key-challenge.test.ts` covers the following:

- **The key and the scorer.** d is sampled by rejection from 32 random bytes.
  The scorer accepts d and rejects d + 1, d + n, 0 and n − d. The last of these
  has the same x-coordinate as d, so it catches a scorer that compares x alone.
- **Reuse.** Every r is equal, every z is the lab's own hash of the message,
  and every signature verifies with the lab's verifier.
- **Counter.** Consecutive nonces differ by exactly 1, recovered from the
  signatures.
- **RFC 6979.** The control returns exactly this lab's RFC 6979 signature.
- **Rules.** A fifth signature, an empty or 257-byte message, a non-null
  challenge argument and a malformed answer are all refused, with exact
  messages. Failures are sticky. No answer is scored while a signature is
  outstanding, and a finished game is closed.
- **One interface.** All three policies present the same shape and the same
  lengths.
- **The worked programs** meet the predictions above on seeded games.

`npm run test:student-mutations` applies 13 mutations to the challenger. Each
must be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.
