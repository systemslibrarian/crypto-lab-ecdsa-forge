import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

const source = readFileSync('src/main.ts', 'utf8') + readFileSync('src/student-challenge.ts', 'utf8');
const readme = readFileSync('README.md', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');

describe('Further reading data', () => {
  it('pins every reviewed DOI and official source in rendered order', () => {
    const papers = readingEntries(READING_DATA).map((entry) => entry.paper);
    expect(papers.flatMap((paper) => paper.doi ? [paper.doi] : [])).toEqual([
      '10.6028/nist.fips.186-5',
      '10.17487/rfc6979',
      '10.48550/arXiv.2611.18449',
    ]);
    expect(papers.flatMap((paper) => paper.url ? [paper.url] : [])).toEqual([
      'https://www.secg.org/SEC1-Ver-1.0.pdf',
      'https://eprint.iacr.org/2025/705',
    ]);
    const markup = renderReadingSection(READING_DATA);
    let previous = -1;
    for (const paper of papers) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.url!;
      const at = markup.indexOf(marker);
      expect(at).toBeGreaterThan(previous);
      previous = at;
    }
  });

  it('maps notes to real exhibit ids and keeps audited Challenge notes free of decimal fractions', () => {
    for (const id of Object.keys(READING_DATA.exhibits)) {
      if (id === 'challenge') expect(source).toContain("withReading('challenge'");
      else expect(source).toContain(`id=\"${id}\"`);
    }
    for (const entry of READING_DATA.exhibits.challenge) expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
  });

  it('keeps README and worksheet source lists synchronized with the data module', () => {
    for (const entry of readingEntries(READING_DATA)) {
      const marker = entry.paper.doi ? `doi:${entry.paper.doi}` : entry.paper.url!;
      expect(readme).toContain(marker);
      expect(worksheet).toContain(marker);
    }
  });
});
