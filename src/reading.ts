import {
  readingEntries,
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant saved-library sections were read before these notes were written.
 * DOI metadata was checked on 11 December 2026. The arXiv DOI is registered
 * with DataCite; Crossref correctly returns no record for that registrar. */
export const READING_DATA = {
  papers: {
    sec1: {
      url: 'https://www.secg.org/SEC1-Ver-1.0.pdf',
      cite: 'Certicom Research, “SEC 1: Elliptic Curve Cryptography,” Version 1.0, Standards for Efficient Cryptography, 2000, pp. 37–39',
      short: 'SEC 1 version 1.0 (2000)',
      library: 'CL21029',
      checkedUtc: '2026-12-11T13:10:00Z',
    },
    fips: {
      doi: '10.6028/nist.fips.186-5',
      cite: 'National Institute of Standards and Technology (US), “Digital Signature Standard (DSS),” FIPS PUB 186-5, 2023, pp. 24–25',
      short: 'NIST FIPS 186-5',
      library: 'CL11487',
      checkedUtc: '2026-12-11T13:10:00Z',
    },
    rfc6979: {
      doi: '10.17487/rfc6979',
      cite: 'T. Pornin, “Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),” RFC 6979, RFC Editor, 2013, pp. 10–12 and 33',
      short: 'Pornin (RFC 6979)',
      library: 'CL21398',
      checkedUtc: '2026-12-11T13:10:00Z',
    },
    affine: {
      url: 'https://eprint.iacr.org/2025/705',
      cite: 'Jamie Gilchrist, William J. Buchanan and Keir Finlow-Bates, “Breaking ECDSA with Two Affinely Related Nonces,” Cryptology ePrint Archive, Report 2025/705, 2025, pp. 6–7',
      short: 'Gilchrist, Buchanan and Finlow-Bates (ePrint 2025/705)',
      library: 'CL2833',
      checkedUtc: '2026-12-11T13:10:00Z',
    },
    deterministicStudy: {
      doi: '10.48550/arXiv.2611.18449',
      cite: 'Ilia Prosianoi, “Deterministic ECDSA on secp256k1: the RFC 6979 assumption, a counterexample, and the state of deployed implementations,” arXiv:2611.18449v1, 2026, pp. 1–3 and 16–21',
      short: 'Prosianoi (arXiv:2611.18449v1)',
      library: 'CL11015',
      checkedUtc: '2026-12-11T13:10:00Z',
    },
  },
  exhibits: {
    'exhibit-1': [
      { paper: 'sec1', why: 'Sections 4.1.3 and 4.1.4 give the signing and verification equations, including the nonzero component and range checks.' },
      { paper: 'fips', why: 'Section 6.4.1 states the current deterministic ECDSA generation procedure and its exceptional failure rule.' },
    ],
    'exhibit-geometry': [
      { paper: 'sec1', why: 'The mathematical conventions connect scalar multiplication and public-key validation to the signature scheme used by the lab.' },
    ],
    'exhibit-attack': [
      { paper: 'affine', why: 'Section 4 derives private-key recovery for two known affinely related nonces and states the required invertible denominator.' },
      { paper: 'sec1', why: 'The standard signing equation supplies the two equations eliminated by the exact-reuse and related-nonce attacks.' },
    ],
    'exhibit-rfc': [
      { paper: 'rfc6979', why: 'Section 3.2 defines the HMAC-DRBG sequence, while Appendix A.2.5 supplies the P-256 known-answer vector used by the tests.' },
      { paper: 'fips', why: 'Step 11 differs from the RFC erratum path when deterministic signing produces a zero signature component; the page states that distinction.' },
      { paper: 'deterministicStudy', why: 'Sections 1–3 isolate the transcript-security assumption, and Appendix B supplies the secp256k1 digest-at-least-order vector.' },
    ],
    challenge: [
      { paper: 'affine', why: 'The counter exercise is the known-step affine case, subject to valid signatures and an invertible elimination denominator.' },
      { paper: 'rfc6979', why: 'The control uses the same deterministic nonce procedure and published P-256 test-vector lineage as the lab signer.' },
      { paper: 'sec1', why: 'Recovery succeeds only when the returned thirty-two-byte scalar reproduces the published point under the standard group operation.' },
    ],
  },
  labels: {
    'exhibit-1': 'What Is ECDSA?',
    'exhibit-geometry': 'The Math You Can See',
    'exhibit-attack': 'The Nonce-Reuse Attack',
    'exhibit-rfc': 'RFC 6979 Deterministic Nonces',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}

export function readingSources() {
  return readingEntries(READING_DATA);
}
