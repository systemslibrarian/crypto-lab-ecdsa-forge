/* What the README says the axe gate scans, held against the specs themselves.
 *
 * Dark became the only theme and the light half of `e2e/a11y.spec.ts` was
 * removed, but the README and that file's own comment went on saying "both
 * themes". The Challenge states are still scanned in both palettes, by
 * `e2e/student-challenge.spec.ts`, so the two claims are checked apart.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const pageSpec = read('../e2e/a11y.spec.ts');
const challengeSpec = read('../e2e/student-challenge.spec.ts');
const readmeLine = (start: string) => {
  const lines = read('../README.md').split('\n').filter((line) => line.startsWith(start));
  expect(lines, `README lines starting "${start}"`).toHaveLength(1);
  return lines[0];
};

describe('the README on the accessibility gate', () => {
  it('names the one theme the full-page scan covers', () => {
    const titles = [...pageSpec.matchAll(/^test\('([^']+)'/gm)].map((match) => match[1]);
    expect(titles).toEqual(['no WCAG A/AA violations in dark theme']);
    expect(pageSpec).not.toContain('both themes');
    const line = readmeLine('  - `e2e/a11y.spec.ts`');
    expect(line).toContain("in the page's dark theme");
    expect(line).not.toMatch(/both|light/);
  });

  it('claims both palettes for the Challenge states only', () => {
    expect(challengeSpec).toContain("for (const theme of ['dark', 'light'] as const)");
    const line = readmeLine('- Browser gate (Playwright)');
    expect(line).toContain('the whole page in its dark theme');
    expect(line).toContain('the Challenge states in both palettes');
    expect(line).not.toContain('both themes');
  });
});
