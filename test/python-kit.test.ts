import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('take-home Python kit', () => {
  it('ships the same helper functions that the page puts in scope', () => {
    // The page loads the shared runner's helpers; the kit carries a copy so that a
    // program that runs on the page also runs at home. They must stay identical.
    expect(readFileSync('python/labkit/helpers.py', 'utf8'))
      .toBe(readFileSync('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py', 'utf8'));
  });
});
