import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write).
 *
 * Relevant saved-library sections were read before the notes were written. DOI metadata was
 * checked on 11 December 2026 (docs/doi-verification.json). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** Element id on the page to the exhibit name that opens each part of a note in src/reading.json. */
export const EXHIBIT_LABELS = {
  'exhibit-1': 'What Is ECDSA?',
  'exhibit-geometry': 'The Math You Can See',
  'exhibit-attack': 'The Nonce-Reuse Attack',
  'exhibit-rfc': 'RFC 6979 Deterministic Nonces',
  challenge: 'Challenge',
} as const;

const withoutFinalStop = (citation: string): string => citation.replace(/\.$/, '');
const linkOf = (record: ReadingRecord): string =>
  record.doi ? `https://doi.org/${record.doi}` : record.officialSource ?? '';

/** The same entries for the Primary sources list in Glossary & Sources, with the exhibits each note names. */
export function readingSources() {
  return READING_LIST.map((record) => ({
    href: linkOf(record),
    cite: withoutFinalStop(record.citation),
    library: record.catalogId,
    exhibits: Object.values(EXHIBIT_LABELS).filter((name) => record.note.includes(`${name}: `)),
    note: record.note,
  }));
}

/** The Further reading entries the Challenge card also cites, by catalog id, and the short name
 * each card link shows. */
const SOURCES = {
  affine: { catalogId: 'CL2833', short: 'Gilchrist, Buchanan and Finlow-Bates (ePrint 2025/705)' },
  rfc6979: { catalogId: 'CL21398', short: 'Pornin (RFC 6979)' },
  sec1: { catalogId: 'CL21029', short: 'SEC 1 version 1.0 (2000)' },
} as const;

export function recordFor(name: keyof typeof SOURCES): ReadingRecord {
  const { catalogId } = SOURCES[name];
  const record = READING_LIST.find((entry) => entry.catalogId === catalogId);
  if (!record) throw new Error(`The Challenge cites ${catalogId}, which is not in src/reading.json.`);
  return record;
}

function paperFromList(name: keyof typeof SOURCES): ReadingPaper {
  const record = recordFor(name);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: withoutFinalStop(record.citation),
    short: SOURCES[name].short,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** What the Challenge card says about each source. Each sentence is also the "Challenge:" part
 * of that entry's note in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: 'affine', why: 'The related-nonce exercise is the affine case k2 = a·k1 + b with a = 1 and b = 1. The attack needs the denominator s2·r1 − s1·r2 to be nonzero modulo n.' },
    { paper: 'rfc6979', why: 'Its section “Generation of k” gives the way the control’s signer makes each nonce from the private key and the message hash.' },
    { paper: 'sec1', why: 'It defines ECDSA key pairs and signatures. A win needs your 32-byte number d to give the published public key Q = d·G.' },
  ],
} as const;

const CARD_READING: ReadingData = {
  papers: { affine: paperFromList('affine'), rfc6979: paperFromList('rfc6979'), sec1: paperFromList('sec1') },
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CARD_READING, id, card);
}
