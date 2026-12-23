# crypto-lab-ecdsa-forge

## What It Is

Browser-based ECDSA (Elliptic Curve Digital Signature Algorithm) demo with full protocol implementation on secp256k1 (Bitcoin, Ethereum) and P-256 (NIST, TLS). Uses @noble/curves for the field arithmetic — pinned `^2.4.0`, while the library's latest independent audit is "at version 2.3.0, in Aug 2026, by [Trail of Bits]", so the shipped version is one release past it; all ECDSA protocol logic is implemented from scratch in this repository. Demonstrates the critical nonce reuse vulnerability that compromised the Sony PS3, Android Bitcoin wallets, and numerous other systems by performing real private key recovery from two signatures sharing a nonce. Shows RFC 6979 deterministic nonces as mitigation, verified against RFC 6979 Appendix A.2.5 and a digest-level secp256k1 `h >= n` vector. The final **Challenge** lets students write that recovery in Python and measure it against reused, related, and RFC 6979 nonces.

## When to Use It

- Understand why TLS certificates, Bitcoin transactions, and SSH/JWT verification rely on ECDSA.
- Teach PS3 nonce reuse and Android wallet RNG failures with real math, not simulation.
- Learn RFC 6979 deterministic nonce derivation and reproducible ECDSA signing behavior.
- Compare randomized and deterministic nonce handling, encodings and implementation tradeoffs with Ed25519. Neither signature family provides post-quantum protection.
- Not for production signing libraries; use @noble/curves or platform-native APIs in production.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ecdsa-forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)**

The demo visualizes ECDSA on both a hand-checkable toy curve and real 256-bit keys: point addition (chord-and-tangent) and the `k·G` walk that makes the discrete-log gap tangible, a transparent two-equations / two-unknowns nonce-reuse attack that recovers a private key live with an explicit recovered-equals-victim proof, and RFC 6979 deterministic nonces shown as the mitigation. Every term is defined and every claim is cited to FIPS 186-5, SEC 1/2, RFC 6979, and the PS3 disclosure.

## Exhibits

1. **What Is ECDSA?** Generate a key, sign, verify, and reject a changed message.
2. **The Math You Can See.** Compare real-number curve geometry with a complete toy finite-field group.
3. **The Nonce-Reuse Attack.** Derive and run private-key recovery on toy and real 256-bit keys.
4. **RFC 6979 Deterministic Nonces.** Compare random and deterministic signing and exercise the control.
5. **ECDSA in the Wild.** Scope real deployment examples without claiming every protocol operation is ECDSA.
6. **ECDSA vs Ed25519.** Compare nonce discipline, encodings, and deployment tradeoffs.
7. **Challenge.** Implement `recover(oracle) -> bytes` in Python and measure exact-key recovery.

## What Can Go Wrong

- This demo uses @noble/curves for scalar multiplication and curve arithmetic. Production systems also need comprehensive side-channel controls and hardened key management.
- The nonce reuse attack here is real. Under one key, reusing nonce k for distinct message hashes permits private key recovery when the required differences are invertible. Identical deterministic signatures do not provide those distinct equations.
- Distinct nonce values are not sufficient by themselves: if `k2 = a*k1 + b (mod n)` for attacker-known or feasibly guessed coefficients and the recovery denominator is invertible, two signatures can also reveal the key. The interactive derivation remains intentionally limited to exact reuse; see [ePrint 2025/705](https://eprint.iacr.org/2025/705).
- The deterministic signer follows RFC 6979's continued HMAC_DRBG sequence and [verified erratum EID 3812](https://www.rfc-editor.org/errata/eid3812) when `r = 0` or `s = 0`. FIPS 186-5 §6.4.1 instead makes deterministic ECDSA output failure in that vanishingly rare case; this lab does not claim the FIPS-specific failure behavior.
- Browser JavaScript timing is noisy and can leak execution patterns; timing and fault attacks are out of scope but relevant in real signing oracles.
- Ed25519 also derives its signing nonce deterministically. If an implementation bug or fault forces the same secret nonce under one key across distinct challenges, the signing scalar can still be recovered. Determinism is not immunity to actual nonce reuse.
- ECDSA signatures are malleable: both (r, s) and (r, n-s) can verify unless low-S normalization is enforced by protocol rules.

## Real-World Usage

ECDSA is standardized in NIST FIPS 186-5 and SEC 1 (§ 4.1); SEC 2 supplies the curve parameters, not the signature scheme. It is used in TLS certificates, legacy and SegWit v0 Bitcoin spends, Ethereum externally owned account transactions, SSH ECDSA keys, secure boot chains, JWT ES256 tokens, and some WebAuthn/passkey credentials. An Ethereum signature authorizes the outer transaction, not every internal contract operation. In WebAuthn, the authenticator signs ceremony data after user presence or local verification; a biometric is one possible local verification method, not the signature itself and not data sent to the relying party. RFC 6979 (Pornin, 2013) deterministic nonces are widely deployed to avoid relying on fresh per-signature randomness; they do not eliminate implementation bugs, faults, or side channels. A November 2026 preprint [isolates an additional transcript-security assumption](https://arxiv.org/abs/2611.18449v1) for deterministic ECDSA at a known public key and reports no attack on actual HMAC_DRBG.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ecdsa-forge
cd crypto-lab-ecdsa-forge
npm install
npm run dev
```

## Related Demos

- [crypto-lab-ed25519-forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/) — EdDSA with deterministic nonces by construction, its own encoding and implementation requirements, and the same broad quantum discrete-log threat.
- [crypto-lab-nonce-lattice](https://systemslibrarian.github.io/crypto-lab-nonce-lattice/) — recovers ECDSA keys from biased nonces via the hidden number problem and LLL.
- [crypto-lab-rsa-forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/) — the other classic signature family (RSA, PSS, PKCS#1) and its pitfalls.
- [crypto-lab-bitcoin-wallet](https://systemslibrarian.github.io/crypto-lab-bitcoin-wallet/) — secp256k1 keys in the BIP-32/39 wallet ecosystem ECDSA signs for.
- [crypto-lab-jwt-forge](https://systemslibrarian.github.io/crypto-lab-jwt-forge/) — JWT/JWS attacks including ES256 and key-confusion failures.

## Development

- Install: `npm install`
- Build: `npm run build`
- Unit tests (Vitest): `npm test` — 69 tests across 8 files.
  - `test/ecdsa.test.ts` — real 256-bit sign/verify round-trips, forgery rejection, and the modular-arithmetic helpers, on both secp256k1 and P-256.
  - `test/attack.test.ts` — nonce-reuse key recovery equals the victim key exactly, the forged signature verifies under the victim public key, and recovery correctly refuses when nonces differ.
  - `test/rfc6979.test.ts` — deterministic-nonce reproducibility, the RFC 6979 Appendix A.2.5 and secp256k1 `h >= n` known-answer vectors, plus injected RFC/EID 3812 `r = 0` / `s = 0` retry paths that advance to a valid candidate.
  - `test/toycurve.test.ts` — hand-checkable toy-curve group structure, ECDSA, and exhaustive nonce-reuse recovery across all `(d, k, e1, e2)`.
- Python kit tests: `npm run test:python` — 15 dependency-free tests: the shared fixtures, the worked programs and the starter, the scorer, the message and call limits, and `run_game.py`, which gives a program only `challenge` and `sign`, ends the run at the first broken rule or at an async call without `await`, and picks the function to run in the same order as the page.
- Browser gate (Playwright): `npm run test:a11y` — 29 tests against the production build, including zero axe violations in both themes (builds are gated on this in CI).
  - `e2e/a11y.spec.ts` — axe-core WCAG A/AA scan in both themes, every `<details>` expanded.
  - `e2e/claims.spec.ts` — the page's load-bearing claims, asserted against the rendered DOM: the recovered private key equals the victim key *and* derives the published public key, the captured signatures verify, the toy panel's integers are re-derived independently, every failure path (no key, no signature, tampered message, identical hashes, degenerate nonce, RFC 6979) is reached and explains itself, and the 18 plotted toy points plus 𝒪 account for the claimed order n = 19.
- Challenge mutations: `npm run test:student-mutations` — 24 source mutations of the challenger and the exercise list, each killed by its owning test with bundle-hash restoration evidence.

## Teaching Features

- **Curve geometry, visualized** — point addition over the reals (chord-and-tangent, plus doubling) and a distinct finite-field group, with the `k·G` walk that makes scalar multiplication tangible. The formula shapes are analogous; the finite-field group uses modular arithmetic and its toy discrete log is easy to recover.
- **Transparent nonce-reuse attack** — the two-equations / two-unknowns derivation, an interactive toy curve (`y² = x³ + 2x + 2 mod 17`, 18 affine points, prime group order 19) where every value is a hand-checkable small integer, and the same attack run live on real 256-bit keys with full values and an explicit recovered-equals-victim proof. On the toy curve the panel runs the actual verification equation on both captured signatures and on a fresh signature minted with the recovered key, so "the secret is exposed" is shown rather than asserted.
- **Glossary & primary sources** — every term defined, every claim cited to FIPS 186-5, SEC 1/2, RFC 6979, and the PS3 disclosure.
- **Accessible & responsive** — skip link, ARIA landmarks/live regions, keyboard-navigable, reduced-motion support, and a mobile layout down to small screens.

## Challenge

Students write `recover(oracle) -> bytes` in Python using shared Challenge release
`2026.12.10.1` and self-hosted Pyodide `314.0.8`. Each fresh game publishes a
secp256k1 public key and permits up to four chosen-message signatures. The
checker accepts exactly 32 big-endian bytes whose scalar reproduces that public
key; the private scalar, nonce state, random state, and results containing
secrets are never placed in exports or share links.

- **Nonce reuse:** two signatures and two lines of algebra recover the key.
- **Related nonces (`k`, `k + 1`, …):** the worked elimination program recovers the key.
- **RFC 6979 control:** neither worked program recovers the key, because no relation
  between the nonces is known.

The downloadable `python/` kit mirrors the game with `oracle.py`, `run_game.py`,
the starter, worked solutions, shared fixtures, and dependency-free tests. As on the
page, its program sees only `challenge` and `sign`, has the same helpers in scope,
and the first broken rule ends the run even when the program catches the error.

## Primary Sources

- **What Is ECDSA?; The Math You Can See; The Nonce-Reuse Attack; Challenge.** Certicom Research, “SEC 1: Elliptic Curve Cryptography,” Version 1.0, Standards for Efficient Cryptography, 2000, pp. 37–39. [Official source (no DOI)](https://www.secg.org/SEC1-Ver-1.0.pdf).
- **What Is ECDSA?; RFC 6979 Deterministic Nonces.** National Institute of Standards and Technology (US), “Digital Signature Standard (DSS),” FIPS PUB 186-5, 2023, pp. 24–25. [doi:10.6028/nist.fips.186-5](https://doi.org/10.6028/nist.fips.186-5).
- **RFC 6979 Deterministic Nonces; Challenge.** T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, RFC Editor, 2013, pp. 10–12 and 33. [doi:10.17487/rfc6979](https://doi.org/10.17487/rfc6979).
- **The Nonce-Reuse Attack; Challenge.** Jamie Gilchrist, William J. Buchanan and Keir Finlow-Bates, “Breaking ECDSA with Two Affinely Related Nonces,” Cryptology ePrint Archive, Report 2025/705, 2025, pp. 6–7. [Official source (no DOI)](https://eprint.iacr.org/2025/705).
- **RFC 6979 Deterministic Nonces.** Ilia Prosianoi, “Deterministic ECDSA on secp256k1: the RFC 6979 assumption, a counterexample, and the state of deployed implementations,” arXiv:2611.18449v1, 2026, pp. 1–3 and 16–21. [doi:10.48550/arXiv.2611.18449](https://doi.org/10.48550/arXiv.2611.18449) (DataCite record; Crossref has no record for this registrar).

The comparison table separates private-key inputs from public-key encodings: [SEC 1 v2.0 §2.3.3](https://www.secg.org/sec1-v2.pdf) specifies the compressed and uncompressed point formats; [RFC 8032 §5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1) specifies Ed25519. Encoded byte counts are not security-bit counts, and [Shor's algorithm](https://arxiv.org/abs/quant-ph/9508027) threatens the discrete-log basis of both signature families on a sufficiently capable quantum computer. Fault tolerance controls errors during computation. Q-Day for either scheme also requires the capacity and speed to forge signatures for real keys.

## Secondary reading

- [Ashutoshkumarsingh: Explaining secp256k1 vs P-256](https://ashutoshkumars1ngh.medium.com/explaining-secp256k1-vs-p-256-secp256r1-7de00ce834a9) (25 January 2026) — a comparison of the two curves. The primary specifications above support exact encodings and nonce rules; its deployment advice predates the December policy changes.

## License

Educational demo repository.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
