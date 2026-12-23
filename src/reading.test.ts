import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_LABELS, EXHIBIT_NOTES, READING_LIST, recordFor } from './reading';

const source = readFileSync('src/main.ts', 'utf8') + readFileSync('src/student-challenge.ts', 'utf8');
const readme = readFileSync('README.md', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');
const page = readFileSync('index.html', 'utf8');
const generatedSection = page.slice(
  page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
  page.indexOf('<!-- END GENERATED FURTHER READING -->'),
);

describe('Further reading data', () => {
  it('pins every reviewed DOI and official source in rendered order', () => {
    expect(READING_LIST.flatMap((paper) => paper.doi ? [paper.doi] : [])).toEqual([
      '10.1007/s102070100002',
      '10.6028/nist.fips.186-5',
      '10.17487/rfc6979',
      '10.1109/icbc67748.2026.11575555',
      '10.48550/arXiv.2611.18449',
      '10.1109/eurosp.2018.00031',
    ]);
    expect(READING_LIST.flatMap((paper) => paper.officialSource ? [paper.officialSource] : [])).toEqual([
      'https://www.secg.org/SEC1-Ver-1.0.pdf',
      'https://eprint.iacr.org/2025/705',
    ]);
    expect(generatedSection).toContain('<section id="further-reading"');
    let previous = -1;
    for (const paper of READING_LIST) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.officialSource!;
      const at = generatedSection.indexOf(marker);
      expect(at).toBeGreaterThan(previous);
      previous = at;
    }
  });

  it('maps notes to real exhibit ids and keeps audited Challenge notes free of decimal fractions', () => {
    for (const [id, name] of Object.entries(EXHIBIT_LABELS)) {
      expect(READING_LIST.some((entry) => entry.note.includes(`${name}: `))).toBe(true);
      if (id === 'challenge') expect(source).toContain("withReading('challenge'");
      else expect(source).toContain(`id=\"${id}\"`);
    }
    for (const entry of EXHIBIT_NOTES.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
      // The Challenge card's sentence is the one that closes that source's Further reading note.
      expect(recordFor(entry.paper).note.endsWith(`Challenge: ${entry.why}`)).toBe(true);
    }
  });

  it('keeps README and worksheet source lists synchronized with the data module', () => {
    for (const entry of READING_LIST) {
      const marker = entry.doi ? `doi:${entry.doi}` : entry.officialSource!;
      expect(readme).toContain(marker);
      expect(worksheet).toContain(marker);
    }
  });
});
