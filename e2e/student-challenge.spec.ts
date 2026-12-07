import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import AxeBuilder from '@axe-core/playwright';
import { auditControlNames, formatControlNameFailures } from './control-names';

const NARROW = { width: 390, height: 844 };
async function boot(page: Page, _theme: 'dark'): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await expect(page.locator('#attack-challenge')).toBeVisible();
}
async function scan(page: Page, state: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 5) })), state).toEqual([]);
  expect(formatControlNameFailures(await auditControlNames(page)), `${state}: controls named only by placeholder/title`).toEqual([]);
}

/** The student Attack Challenge, driven the way a student drives it. */
async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
}
async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}
async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('student attack challenge', () => {
  test.setTimeout(300_000);

  test('worked programs reach their predictions; the control holds', async ({ page }) => {
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(e.message));
    await boot(page, 'dark');
    await select(page, 'ecdsa-reuse');
    await loadWorked(page);
    await expect(page.locator('#student-reference-values')).toContainText('Success 1.');
    expect(await runBatch(page, 10)).toBe(10);
    const download = page.waitForEvent('download');
    await page.locator('#student-export').click();
    const path = await (await download).path();
    if (!path) throw new Error('Export did not create a local download.');
    const report = JSON.parse(await readFile(path, 'utf8'));
    expect(report.counts).toMatchObject({ completed: 10, errors: 0 });
    await select(page, 'ecdsa-counter');
    await loadWorked(page);
    expect(await runBatch(page, 10)).toBe(10);
    await select(page, 'ecdsa-rfc6979');
    await loadWorked(page);
    expect(await runBatch(page, 10)).toBe(0);
    expect(errors).toEqual([]);
  });

  test('invalid calls and answers abort the batch', async ({ page }) => {
    await boot(page, 'dark');
    await select(page, 'ecdsa-reuse');
    for (const code of [
      "async function attack(oracle) { await oracle.challenge(null); return 'ABC'; }",
      "async function attack(oracle) { for (let i = 0; i < 5; i++) await oracle.sign(new Uint8Array([i + 1])); return '1'; }",
      "async function attack(oracle) { try { await oracle.challenge(1); } catch {} return '1'; }"
    ]) {
      await page.locator('#student-code').fill(code);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
      await expect(page.locator('#student-completed')).toHaveText('0');
      await expect(page.locator('#student-errors')).toHaveText('1');
      await expect(page.locator('#student-export')).toBeDisabled();
    }
  });

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`challenge states pass the lab's accessibility gate at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await boot(page, 'dark');
      await page.locator('#attack-challenge').scrollIntoViewIfNeeded();
      // The page's own control styles must not break the runner's layout.
      const label = await page.locator('#student-code-label').boundingBox();
      const reset = await page.locator('#student-reset').boundingBox();
      if (!label || !reset) throw new Error('code label or reset button not rendered');
      expect(label.width).toBeGreaterThan(150);
      const overlap = label.x < reset.x + reset.width && reset.x < label.x + label.width && label.y < reset.y + reset.height && reset.y < label.y + label.height;
      expect(overlap, 'Restore starter overlaps the code label').toBe(false);
      await scan(page, 'challenge ready');
      await select(page, 'ecdsa-reuse');
      await loadWorked(page);
      await page.locator('#student-step').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 60_000 });
      await scan(page, 'worked attack, one committed game');
      await page.locator('#student-code').fill("async function attack(oracle) { await oracle.challenge(1); return '1'; }");
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
      await scan(page, 'oracle error');
    });
  }
});
