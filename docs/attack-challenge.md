# Challenge: recover an ECDSA private key from signatures

Worksheet for instructors and students. The **Challenge** is the final exhibit
on the live page. It runs student Python in the shared Crypto Lab runner,
pinned to release `2026.12.10.1` with self-hosted Pyodide `314.0.8`.

## The game

This is a key-search game, not a guessing game.

1. Each game draws a fresh secp256k1 key pair, with d uniform in [1, n − 1].
2. The program calls `challenge(None)` once and receives the curve name, n and the
   compressed public key.
3. It may call `sign(bytes)` up to four times. Each call returns the hash z
   that ECDSA signs, and the signature (r, s).
4. It returns the private scalar as exactly 32 big-endian bytes.
5. **It wins if d·G equals the public key.** The answer is checked by scalar
   multiplication, not by comparing against a stored value.

| Exercise | Nonce policy |
|---|---|
| Nonce reuse | one random k for every signature (the PS3 failure) |
| Related nonces | a random first k, then k + 1, k + 2, … |
| Control | RFC 6979 deterministic nonces, from this lab's own signer |

## Predictions, worked out before the code

| Program | Exercise | Predicted success rate |
|---|---|---|
| Reuse algebra: k = (z1 − z2)/(s1 − s2), d = (s1·k − z1)/r | Nonce reuse | 100% (s1 = s2 only when both messages have the same hash, so sign two different messages) |
| Same program | Related nonces | 0%: the r values differ, so the subtraction no longer cancels k |
| Related-nonce algebra: d = (s1·z2 − s2·z1 − s1·s2)/(s2·r1 − s1·r2) | Related nonces | 100% |
| Either program | RFC 6979 | 0%: no known relation between nonces; a guess of d is right about once in 2^256 games |

The related-nonce case is the one the README cites from ePrint 2025/705: two
different nonces related by a known step leak the key just as surely as one
repeated nonce.

## How the checker is tested

`test/key-challenge.test.ts` covers the following:

- **Fresh games.** Every game the page makes draws its key and its first
  nonce from `crypto.getRandomValues`, and each exercise plays its own nonce
  policy.
- **The key and the scorer.** d is sampled by rejection from 32 random bytes.
  The scorer accepts d and rejects d + 1, d + n, 0 and n − d. The last of these
  has the same x-coordinate as d, so it catches a scorer that compares x alone.
- **Reuse.** Every r is equal, every z is the lab's own hash of the message,
  and every signature verifies with the lab's verifier.
- **Counter.** Consecutive nonces differ by exactly 1, recovered from the
  signatures.
- **RFC 6979.** The control returns exactly this lab's RFC 6979 signature.
- **Rules.** A fifth signature, an empty or 257-byte message, a message that
  is not bytes, a non-null challenge argument and a malformed answer are all
  refused, with exact messages; 1-byte and 256-byte messages are accepted.
  Failures are sticky: after a refused call, even the right key is not scored.
  No answer is scored while a signature is outstanding, and a finished game is
  closed.
- **One interface.** All three policies present the same shape and the same
  lengths.
- **The worked programs** meet the predictions above on seeded games.

`npm run test:student-mutations` applies 24 mutations to the challenger and
the exercise list. Each must be caught by its named owning assertion. The
evidence is in `docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.

## Further reading

- **What Is ECDSA?; The Math You Can See; The Nonce-Reuse Attack; Challenge.** Certicom Research, “SEC 1: Elliptic Curve Cryptography,” Version 1.0, Standards for Efficient Cryptography, 2000, pp. 37–39. [Official source (no DOI)](https://www.secg.org/SEC1-Ver-1.0.pdf).
- **What Is ECDSA?** Don B. Johnson, Alfred Menezes and Scott A. Vanstone, “The Elliptic Curve Digital Signature Algorithm (ECDSA),” International Journal of Information Security, vol. 1, no. 1, 2001, pp. 36–63. [doi:10.1007/s102070100002](https://doi.org/10.1007/s102070100002).
- **What Is ECDSA?; RFC 6979 Deterministic Nonces.** National Institute of Standards and Technology (US), “Digital Signature Standard (DSS),” FIPS PUB 186-5, 2023, pp. 24–25. [doi:10.6028/nist.fips.186-5](https://doi.org/10.6028/nist.fips.186-5).
- **RFC 6979 Deterministic Nonces; Challenge.** T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, RFC Editor, 2013, pp. 10–12 and 33. [doi:10.17487/rfc6979](https://doi.org/10.17487/rfc6979).
- **The Nonce-Reuse Attack; Challenge.** Jamie Gilchrist, William J. Buchanan and Keir Finlow-Bates, “Breaking ECDSA with Two Affinely Related Nonces,” Cryptology ePrint Archive, Report 2025/705, 2025, pp. 6–7. [Official source (no DOI)](https://eprint.iacr.org/2025/705).
- **The Nonce-Reuse Attack.** Yash Madhwal, Andrey Seoev, Raffaele Della Pietra, Anastasiia Smirnova and Yury Yanovich, “Chain Reactions: How Nonce Collisions in ECDSA Compromise Polygon MEV Searchers,” IEEE International Conference on Blockchain and Cryptocurrency (ICBC), 2026, pp. 1–3. [doi:10.1109/icbc67748.2026.11575555](https://doi.org/10.1109/icbc67748.2026.11575555).
- **RFC 6979 Deterministic Nonces.** Ilia Prosianoi, “Deterministic ECDSA on secp256k1: the RFC 6979 assumption, a counterexample, and the state of deployed implementations,” arXiv:2611.18449v1, 2026, pp. 1–3 and 16–21. [doi:10.48550/arXiv.2611.18449](https://doi.org/10.48550/arXiv.2611.18449) (DataCite record; Crossref has no record for this registrar).
- **RFC 6979 Deterministic Nonces.** Damian Poddebniak, Juraj Somorovsky, Sebastian Schinzel, Manfred Lochter and Paul Rösler, “Attacking Deterministic Signature Schemes Using Fault Attacks,” IEEE European Symposium on Security and Privacy, 2018, pp. 338–352. [doi:10.1109/eurosp.2018.00031](https://doi.org/10.1109/eurosp.2018.00031).
