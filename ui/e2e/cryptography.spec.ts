import { test, expect } from './fixtures';

test('/cryptography loads inventory and document coverage', async ({ page }) => {
  await page.goto('/cryptography');
  await expect(page.getByRole('heading', { level: 1, name: 'Cryptography inventory' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Document coverage' })).toBeVisible();
  await expect(page.getByRole('heading', { level: 2, name: 'Declared assets' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Asset inventory' })).toBeVisible();
});
