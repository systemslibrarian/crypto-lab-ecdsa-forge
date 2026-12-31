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
7. **Glossary & Sources.** Look up every term and the sources behind the claims.
8. **Challenge.** Implement `recover(oracle) -> bytes` in Python and measure exact-key recovery.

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

## Development

- Install: `npm install`
- Build: `npm run build`
- Unit tests (Vitest): `npm test` — 71 tests across 9 files.
  - `test/ecdsa.test.ts` — real 256-bit sign/verify round-trips, forgery rejection, and the modular-arithmetic helpers, on both secp256k1 and P-256.
  - `test/attack.test.ts` — nonce-reuse key recovery equals the victim key exactly, the forged signature verifies under the victim public key, and recovery correctly refuses when nonces differ.
  - `test/rfc6979.test.ts` — deterministic-nonce reproducibility, the RFC 6979 Appendix A.2.5 and secp256k1 `h >= n` known-answer vectors, plus injected RFC/EID 3812 `r = 0` / `s = 0` retry paths that advance to a valid candidate.
  - `test/toycurve.test.ts` — hand-checkable toy-curve group structure, ECDSA, and exhaustive nonce-reuse recovery across all `(d, k, e1, e2)`.
- Python kit tests: `npm run test:python` — 22 dependency-free tests: the shared fixtures, the worked programs and the starter, the scorer, the message and call limits, and `run_game.py`, which gives a program only `challenge` and `sign`, ends the run at the first broken rule or at an async call without `await`, picks the function to run in the same order as the page, and runs the program in its own process, out of reach of the private key.
- Browser gate (Playwright): `npm run test:a11y` — 29 tests against the production build, including zero axe violations on the whole page in its dark theme and on the Challenge states in both palettes, dark and the stylesheet's unused light one (builds are gated on this in CI).
  - `e2e/a11y.spec.ts` — axe-core WCAG A/AA scan in the page's dark theme, every `<details>` expanded.
  - `e2e/claims.spec.ts` — the page's load-bearing claims, asserted against the rendered DOM: the recovered private key equals the victim key *and* derives the published public key, the captured signatures verify, the toy panel's integers are re-derived independently, every failure path (no key, no signature, tampered message, identical hashes, degenerate nonce, RFC 6979) is reached and explains itself, and the 18 plotted toy points plus 𝒪 account for the claimed order n = 19.
- Challenge mutations: `npm run test:student-mutations` — 24 source mutations of the challenger and the exercise list, each killed by its owning test with bundle-hash restoration evidence.

## Teaching Features

- **Curve geometry, visualized** — point addition over the reals (chord-and-tangent, plus doubling) and a distinct finite-field group, with the `k·G` walk that makes scalar multiplication tangible. The formula shapes are analogous; the finite-field group uses modular arithmetic and its toy discrete log is easy to recover.
- **Transparent nonce-reuse attack** — the two-equations / two-unknowns derivation, an interactive toy curve (`y² = x³ + 2x + 2 mod 17`, 18 affine points, prime group order 19) where every value is a hand-checkable small integer, and the same attack run live on real 256-bit keys with full values and an explicit recovered-equals-victim proof. On the toy curve the panel runs the actual verification equation on both captured signatures and on a fresh signature minted with the recovered key, so "the secret is exposed" is shown rather than asserted.
- **Glossary & primary sources** — every term defined, every claim cited to FIPS 186-5, SEC 1/2, RFC 6979, and the PS3 disclosure.
- **Accessible & responsive** — skip link, ARIA landmarks/live regions, keyboard-navigable, reduced-motion support, and a mobile layout down to small screens.

## Challenge

Students write `recover(oracle) -> bytes` in Python using shared Challenge release
`2026.12.29.1` and self-hosted Pyodide `314.0.8`. Each fresh game publishes a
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

## Comparison Table Sources

The comparison table separates private-key inputs from public-key encodings: [SEC 1 v2.0 §2.3.3](https://www.secg.org/sec1-v2.pdf) specifies the compressed and uncompressed point formats; [RFC 8032 §5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1) specifies Ed25519. Encoded byte counts are not security-bit counts, and [Shor's algorithm](https://arxiv.org/abs/quant-ph/9508027) threatens the discrete-log basis of both signature families on a sufficiently capable quantum computer. Fault tolerance controls errors during computation. Q-Day for either scheme also requires the capacity and speed to forge signatures for real keys.

## Secondary reading

- [Ashutoshkumarsingh: Explaining secp256k1 vs P-256](https://ashutoshkumars1ngh.medium.com/explaining-secp256k1-vs-p-256-secp256r1-7de00ce834a9) (25 January 2026) — a comparison of the two curves. The primary specifications above support exact encodings and nonce rules; its deployment advice predates the December policy changes.

## License

Educational demo repository.

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST asked organizations to move quickly from prime-field elliptic curves other than P-384 and P-521 to post-quantum cryptography. That covers both curves in this lab. The statement names **ECDSA with P-256**. It does not name secp256k1, but secp256k1 is a curve of that kind. The same day, NIST listed elliptic curves smaller than 384 bits, including P-256, as deprecated. After 2027 they are disallowed, except for legacy use such as verifying signatures on information that is already protected. NIST’s tables do not list secp256k1 by name. The statement publishes no attack, cost, or security level. For new designs, plan for a post-quantum signature such as ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). The nonce-reuse attack in this lab is a separate problem: it comes from a signing mistake, not from the curve. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [NIST transitions](https://csrc.nist.gov/projects/crypto-transitions) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **ECDSA specification (SEC 1).** Certicom Research, “SEC 1: Elliptic Curve Cryptography,” Version 1.0, Standards for Efficient Cryptography, 2000, pp. 37–39. [Official source (no DOI)](https://www.secg.org/SEC1-Ver-1.0.pdf). What Is ECDSA?: Sections 4.1.3 and 4.1.4 give the signing and verification equations, including the nonzero component and range checks. The Math You Can See: The mathematical conventions connect scalar multiplication and public-key validation to the signature scheme used by the lab. The Nonce-Reuse Attack: The standard signing equation supplies the two equations eliminated by the exact-reuse and related-nonce attacks. Challenge: It defines ECDSA key pairs and signatures. A win needs your 32-byte number d to give the published public key Q = d·G.
- **The ECDSA journal paper.** Don B. Johnson, Alfred Menezes and Scott A. Vanstone, “The Elliptic Curve Digital Signature Algorithm (ECDSA),” International Journal of Information Security, vol. 1, no. 1, 2001, pp. 36–63. [doi:10.1007/s102070100002](https://doi.org/10.1007/s102070100002). What Is ECDSA?: A journal paper on ECDSA itself, the signature scheme whose key generation, signing and verification this exhibit runs and whose nonce the later exhibits attack.
- **Digital Signature Standard.** National Institute of Standards and Technology (US), “Digital Signature Standard (DSS),” FIPS PUB 186-5, 2023, pp. 24–25. [doi:10.6028/nist.fips.186-5](https://doi.org/10.6028/nist.fips.186-5). What Is ECDSA?: Section 6.4.1 states the current deterministic ECDSA generation procedure and its exceptional failure rule. RFC 6979 Deterministic Nonces: Step 11 differs from the RFC erratum path when deterministic signing produces a zero signature component; the page states that distinction.
- **Deterministic nonce derivation (RFC 6979).** T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, RFC Editor, 2013, pp. 10–12 and 33. [doi:10.17487/rfc6979](https://doi.org/10.17487/rfc6979). RFC 6979 Deterministic Nonces: Section 3.2 defines the HMAC-DRBG sequence, while Appendix A.2.5 supplies the P-256 known-answer vector used by the tests. Challenge: Its section “Generation of k” gives the way the control’s signer makes each nonce from the private key and the message hash.
- **Key recovery from two related nonces.** Jamie Gilchrist, William J. Buchanan and Keir Finlow-Bates, “Breaking ECDSA with Two Affinely Related Nonces,” Cryptology ePrint Archive, Report 2025/705, 2025, pp. 6–7. [Official source (no DOI)](https://eprint.iacr.org/2025/705). The Nonce-Reuse Attack: Section 4 derives private-key recovery for two known affinely related nonces and states the required invertible denominator. Challenge: The related-nonce exercise is the affine case k2 = a·k1 + b with a = 1 and b = 1. The attack needs the denominator s2·r1 − s1·r2 to be nonzero modulo n.
- **Nonce reuse on a production blockchain.** Yash Madhwal, Andrey Seoev, Raffaele Della Pietra, Anastasiia Smirnova and Yury Yanovich, “Chain Reactions: How Nonce Collisions in ECDSA Compromise Polygon MEV Searchers,” IEEE International Conference on Blockchain and Cryptocurrency (ICBC), 2026, pp. 1–3. [doi:10.1109/icbc67748.2026.11575555](https://doi.org/10.1109/icbc67748.2026.11575555). The Nonce-Reuse Attack: Reports systematic nonce reuse and predictable nonce patterns in the on-chain ECDSA signatures of Polygon MEV searchers, and shows that the linear relations between those signatures let a passive attacker recover the private keys with elementary algebra, the same kind of algebra this exhibit uses on a reused nonce.
- **What the security of RFC 6979 nonces assumes.** Ilia Prosianoi, “Deterministic ECDSA on secp256k1: the RFC 6979 assumption, a counterexample, and the state of deployed implementations,” arXiv:2611.18449v1, 2026, pp. 1–3 and 16–21. [doi:10.48550/arXiv.2611.18449](https://doi.org/10.48550/arXiv.2611.18449). RFC 6979 Deterministic Nonces: Sections 1–3 isolate the transcript-security assumption, and Appendix B supplies the secp256k1 digest-at-least-order vector.
- **Fault attacks on deterministic signatures.** Damian Poddebniak, Juraj Somorovsky, Sebastian Schinzel, Manfred Lochter and Paul Rösler, “Attacking Deterministic Signature Schemes Using Fault Attacks,” IEEE European Symposium on Security and Privacy, 2018, pp. 338–352. [doi:10.1109/eurosp.2018.00031](https://doi.org/10.1109/eurosp.2018.00031). RFC 6979 Deterministic Nonces: Shows that removing the random number generator from deterministic ECDSA and EdDSA enables new kinds of fault attacks, describes practical Rowhammer attack scenarios against EdDSA, and states what a protocol must allow before it is vulnerable: the risk behind this exhibit’s warning that determinism does not protect against fault injection.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Nonce Lattice](https://systemslibrarian.github.io/crypto-lab-nonce-lattice/)
- [RSA Forge](https://systemslibrarian.github.io/crypto-lab-rsa-forge/)
- [Bitcoin Wallet](https://systemslibrarian.github.io/crypto-lab-bitcoin-wallet/)
- [JWT Forge](https://systemslibrarian.github.io/crypto-lab-jwt-forge/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
