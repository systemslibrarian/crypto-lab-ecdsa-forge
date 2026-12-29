import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync } from 'node:fs';
import { auditControlNames, formatControlNameFailures } from './control-names';
import { HINTS } from '../src/challenge-hints';

/** The worked nonce-reuse program, as the kit and the page ship it. */
const PYTHON_REUSE_ATTACK = readFileSync(new URL('../python/solutions/reuse.py', import.meta.url), 'utf8');

const NARROW = { width: 390, height: 844 };

async function boot(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await expect(page.locator('#challenge')).toBeVisible();
}

async function scan(page: Page, state: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 5) })), state).toEqual([]);
  expect(formatControlNameFailures(await auditControlNames(page)), `${state}: controls named only by placeholder/title`).toEqual([]);
}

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

test.describe('Python key-recovery Challenge', () => {
  test.setTimeout(300_000);

  test('worked programs reach the preserved predictions and the control holds', async ({ page }) => {
    const errors: string[] = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await boot(page);
    await select(page, 'ecdsa-reuse');
    await loadWorked(page);
    await expect(page.locator('#student-reference-values')).toContainText('Predicted success rate: 100%.');
    expect(await runBatch(page, 10)).toBe(10);

    const download = page.waitForEvent('download');
    await page.locator('#student-export').click();
    const path = await (await download).path();
    if (!path) throw new Error('Export did not create a local download.');
    const report = JSON.parse(await readFile(path, 'utf8'));
    expect(report.counts).toMatchObject({ completed: 10, errors: 0 });
    expect(report.lastGame.record).toEqual({ policy: 'reuse', signatures: 2, answerBytes: 32 });
    expect(JSON.stringify(report.lastGame)).not.toMatch(/private|nonce|randomState/);

    await select(page, 'ecdsa-counter');
    // Control for the related-nonce exercise: the nonce-reuse program needs one shared r and loses every game.
    await page.locator('#student-code').fill(PYTHON_REUSE_ATTACK);
    expect(await runBatch(page, 10)).toBe(0);
    await loadWorked(page);
    expect(await runBatch(page, 10)).toBe(10);
    await select(page, 'ecdsa-rfc6979');
    await loadWorked(page);
    expect(await runBatch(page, 10)).toBe(0);
    expect(errors).toEqual([]);
  });

  test('invalid calls and answers abort the batch', async ({ page }) => {
    await boot(page);
    for (const [code, message] of [
      ['def recover(oracle) -> bytes:\n    oracle.challenge(None)\n    oracle.challenge(None)\n    return bytes(32)\n', 'This game publishes the challenge exactly once.'],
      ['def recover(oracle) -> bytes:\n    for value in range(5):\n        oracle.sign(bytes([value + 1]))\n    return bytes(32)\n', 'This game signs at most 4 messages.'],
      ['def recover(oracle) -> bytes:\n    oracle.sign("text")\n    return bytes(32)\n', 'sign expects bytes.'],
      ['def recover(oracle) -> bytes:\n    oracle.sign(bytes(257))\n    return bytes(32)\n', 'A message must have 1 to 256 bytes.'],
      ['def recover(oracle) -> bytes:\n    oracle.challenge(None)\n    return bytes(31)\n', 'recover must return exactly 32 big-endian private-key bytes.'],
      // A caught error still ends the game, even when the program then returns the right key.
      [`def recover(oracle) -> bytes:\n    game = oracle.challenge(None)\n    try:\n        oracle.challenge(None)\n    except Exception:\n        pass\n${PYTHON_REUSE_ATTACK.split('\n').slice(2).join('\n')}`, 'This game publishes the challenge exactly once.'],
    ] as const) {
      await page.locator('#student-code').fill(code);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
      await expect(page.locator('#student-errors')).toHaveText('1');
      await expect(page.locator('#student-export')).toBeDisabled();
    }
  });

  for (const theme of ['dark', 'light'] as const) {
    for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
      test(`Challenge states pass the accessibility gate in ${theme} at ${viewport.width}px`, async ({ page }) => {
        await page.setViewportSize(viewport);
        await boot(page);
        if (theme === 'light') await page.locator('html').evaluate((node) => node.setAttribute('data-theme', 'light'));
        await page.locator('#challenge').scrollIntoViewIfNeeded();
        const label = await page.locator('#student-code-label').boundingBox();
        const reset = await page.locator('#student-reset').boundingBox();
        if (!label || !reset) throw new Error('code label or reset button not rendered');
        expect(label.width).toBeGreaterThan(150);
        const overlap = label.x < reset.x + reset.width && reset.x < label.x + label.width
          && label.y < reset.y + reset.height && reset.y < label.y + label.height;
        expect(overlap, 'Restore starter overlaps the code label').toBe(false);
        await scan(page, `Challenge ready, ${theme}`);
        await loadWorked(page);
        await page.locator('#student-step').click();
        await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
        await scan(page, `worked recovery, one committed game, ${theme}`);
        await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    oracle.challenge(1)\n    return bytes(32)\n');
        await page.locator('#student-run').click();
        await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
        await scan(page, `oracle error, ${theme}`);
      });
    }
  }
});

test('Challenge has the standard identity, order, Python entry point, redirects and lazy assets', async ({ page }) => {
  const runtimeRequests: string[] = [];
  page.on('request', (request) => {
    if (request.url().includes('/pyodide/') || request.url().includes('/runtime-')) runtimeRequests.push(request.url());
  });
  await boot(page);
  await expect(page.locator('#challenge .challenge-title-row h2')).toHaveText('Challenge');
  await expect(page.locator('#challenge .challenge-kind')).toHaveText('Recover');
  await expect(page.locator('#challenge .challenge-level')).toHaveText('Intermediate');
  await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
  await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
  await expect(page.locator('#student-code')).toHaveValue(/def recover\(oracle\) -> bytes:/);
  await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'ecdsa-forge-python-kit.zip');
  await expect(page.locator('.challenge-callout a')).toHaveAttribute('href', '#challenge');
  expect(await page.locator('.challenge-callout').evaluate((node) => node.previousElementSibling?.classList.contains('cl-hero'))).toBe(true);
  await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.29.1');
  await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
  expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual(
    ['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit'],
  );
  expect(await page.locator('main > section').last().getAttribute('id')).toBe('challenge');
  expect(runtimeRequests).toEqual([]);

  for (const legacy of ['#attack-challenge', '#student-adversary']) {
    await page.goto('about:blank');
    await page.goto(`./${legacy}`);
    await expect(page.locator('#challenge')).toBeVisible();
    expect(new URL(page.url()).hash).toBe('#challenge');
  }
  const kit = await page.request.get('./ecdsa-forge-python-kit.zip');
  expect(kit.status()).toBe(200);
});

test('result lifecycle preserves no-op events, retires edits, reruns freshly and ignores an active duplicate', async ({ page }) => {
  test.setTimeout(180_000);
  await boot(page);
  await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes(32)\n');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
  const first = await page.locator('#student-state').getAttribute('data-run-id');
  for (const id of ['student-code', 'student-trials', 'student-prediction']) await page.locator(`#${id}`).dispatchEvent('input');
  await page.locator('#student-exercise').dispatchEvent('change');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
  await page.locator('#student-trials').fill('11');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
  await expect(page.locator('#student-state')).toContainText('Run again');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await page.locator('#student-run').dispatchEvent('click');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
  const second = await page.locator('#student-state').getAttribute('data-run-id');
  expect(second).not.toBe(first);
  await expect(page.locator('#student-batches-attempted')).toHaveText('2');
});

test('FAIL-CLOSED: Python exceptions and wrong return types name their cause', async ({ page }) => {
  test.setTimeout(180_000);
  await boot(page);
  for (const [source, message] of [
    ['def recover(oracle) -> bytes:\n    raise ValueError("student test failure")\n', 'ValueError: student test failure'],
    ['def recover(oracle) -> bytes:\n    return "not bytes"\n', 'must return exactly 32 big-endian private-key bytes'],
  ]) {
    await page.locator('#student-code').fill(source!);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(message!);
    await expect(page.locator('#student-completed')).toHaveText('0');
  }
});

test('FAIL-CLOSED: Python timeout terminates its worker and a later run recovers', async ({ page }) => {
  test.setTimeout(180_000);
  await boot(page);
  await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    while True:\n        pass\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(/exceeded its \d+ ms time limit/);
  await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return bytes(32)\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await expect(page.locator('#student-completed')).toHaveText('1');
});

test('FAIL-CLOSED: Python runtime-load failure explains the kit fallback and retries', async ({ page }) => {
  test.setTimeout(180_000);
  await page.route('**/pyodide/pyodide.asm.wasm', (route) => route.abort());
  await boot(page);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(/Python could not be loaded|Python could not start/);
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'ecdsa-forge-python-kit.zip');
  await page.unroute('**/pyodide/pyodide.asm.wasm');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
});

test('shared links import source without executing it', async ({ page, context }) => {
  const source = 'def recover(oracle) -> bytes:\n    raise RuntimeError("must not run during import")\n';
  await boot(page);
  await page.locator('#student-code').fill(source);
  await page.locator('#student-share').click();
  const shared = await page.locator('#student-share-link').inputValue();
  expect(shared).toContain('#share=');
  const imported = await context.newPage();
  const runtimeRequests: string[] = [];
  imported.on('request', (request) => {
    if (request.url().includes('/pyodide/') || request.url().includes('/runtime-')) runtimeRequests.push(request.url());
  });
  await imported.goto(shared);
  await expect(imported.locator('#student-code')).toHaveValue(source);
  await expect(imported.locator('#student-state')).toHaveAttribute('data-state', 'ready');
  expect(runtimeRequests).toEqual([]);
});

test('FAIL-CLOSED: oversized share code names the cap and creates no link', async ({ page }) => {
  await boot(page);
  await page.locator('#student-code').fill(`# ${'x'.repeat(9_000)}\ndef recover(oracle) -> bytes:\n    return bytes(32)\n`);
  await page.locator('#student-share').click();
  await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  await expect(page.locator('#student-share-status')).toContainText('limit is 8,000');
  await expect(page.locator('#student-share-link')).toHaveValue('');
});

test('every exercise has its own three hints, opened one at a time above the solution', async ({ page }) => {
  await page.goto('./#challenge');
  const exercise = page.locator('#student-exercise');
  await expect(exercise).toBeVisible();
  const items = page.locator('#student-hint-list > li');
  const next = page.locator('#student-hint-next');
  const ids = await exercise.locator('option').evaluateAll((all) => all.map((option) => (option as HTMLOptionElement).value));
  expect([...ids].sort()).toEqual(Object.keys(HINTS).sort());
  for (const [id, hints] of Object.entries(HINTS)) {
    await exercise.selectOption(id);
    await expect(items).toHaveCount(0);
    for (const [index, text] of [hints.look, hints.idea, hints.outline].entries()) {
      await next.click();
      await expect(items).toHaveCount(index + 1);
      await expect(items.last().locator('p')).toHaveText(text);
    }
    await expect(next).toBeHidden();
  }
  expect(await page.locator('#student-hints').evaluate((hints) => hints.nextElementSibling?.id)).toBe('student-worked');
});
