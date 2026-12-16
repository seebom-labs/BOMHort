import { test, expect } from './fixtures';

test('KEV override identifies the winning deadline in the live list UI', async ({ page }) => {
  await page.route('**/api/v1/vulnerabilities?**', async (route) => {
    await route.fulfill({
      json: {
        data: [{
          vuln_id: 'CVE-2099-88901',
          severity: 'CRITICAL',
          purl: 'pkg:golang/example.com/kev-sla@v1',
          summary: 'KEV deadline precedes the SLA target',
          source_file: 'kev-sla.spdx.json',
          discovered_at: '2026-12-11T00:00:00Z',
          dependency_scope: 'direct',
          sla_status: 'overdue',
          due_date: '2026-12-14',
          due_date_source: 'kev',
          days_remaining: -2,
        }],
        total: 1,
        page: 1,
        page_size: 500,
      },
    });
  });

  await page.goto('/vulnerabilities');
  await expect(page.locator('.vuln-row')).toHaveCount(1);
  await expect(page.locator('.sla-badge')).toHaveAttribute(
    'title', 'Target due date: 2026-12-14 (KEV deadline, earlier than SLA target)',
  );
});
