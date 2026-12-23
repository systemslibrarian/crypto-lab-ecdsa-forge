import { expect, test } from '@playwright/test';

const dois = [
  '10.1007/s102070100002',
  '10.6028/nist.fips.186-5',
  '10.17487/rfc6979',
  '10.1109/icbc67748.2026.11575555',
  '10.48550/arXiv.2611.18449',
  '10.1109/eurosp.2018.00031',
];
const official = [
  'https://www.secg.org/SEC1-Ver-1.0.pdf',
  'https://eprint.iacr.org/2025/705',
];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(8);
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );
  const hrefs = await section.locator('a:not([href^="https://doi.org/"])').evaluateAll((nodes) => nodes.map((node) => (node as HTMLAnchorElement).href));
  expect(hrefs).toEqual(official);
});
