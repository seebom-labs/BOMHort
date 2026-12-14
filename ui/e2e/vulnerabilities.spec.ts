import { test, expect, first, api } from './fixtures';

type Vuln = { vuln_id: string; cve_id: string; severity: string };

test.describe('Vulnerabilities', () => {
  test('/vulnerabilities renders a virtual list, filters by id and scope, exports a report', async ({
    page,
  }) => {
    const { total } = await api<{ total: number }>(page, '/vulnerabilities?page_size=1');
    const vuln = await first<Vuln>(page, '/vulnerabilities?page_size=1');

    await page.goto('/vulnerabilities');
    await expect(page.getByRole('heading', { level: 1, name: 'Vulnerabilities' })).toBeVisible();
    const rows = page.locator('.vuln-row');
    await expect(rows.first()).toBeVisible();
    // Virtual scroll: the DOM must hold a window of rows, never the whole result set.
    expect(await rows.count()).toBeLessThanOrEqual(Math.min(total, 60));

    await page.getByPlaceholder(/Filter by CVE/).fill(vuln.vuln_id);
    await expect(rows.first()).toContainText(vuln.cve_id || vuln.vuln_id);
    await page.getByPlaceholder(/Filter by CVE/).fill('CVE-1900-0000');
    await expect(page.locator('.state')).toContainText('No vulnerability matches');
    await page.getByPlaceholder(/Filter by CVE/).fill('');

    await page.getByLabel('Dependency scope filter').selectOption('direct');
    await expect(page.locator('.export-btn')).toHaveAttribute('href', /scope=direct/);
    await expect(page.locator('.viewport')).not.toHaveClass(/stale/);
    await page.getByLabel('Dependency scope filter').selectOption('');

    await page.getByLabel('Advisory source filter').selectOption('private');
    await expect(page.locator('.export-btn')).toHaveAttribute('href', /source=private/);
    await expect(page.locator('.viewport')).not.toHaveClass(/stale/);
    await page.getByLabel('Advisory source filter').selectOption('');

    const href = await page.locator('.export-btn').getAttribute('href');
    expect(href).toContain('/api/v1/');
    expect((await page.request.get(href!)).ok()).toBeTruthy();

    await rows.first().locator('.vuln-id').click();
    await expect(page).toHaveURL(/\/cve-impact\?vuln=/);
  });

  test('/cve-impact searches by id, groups by project and links to versions', async ({ page }) => {
    const vuln = await first<Vuln>(page, '/vulnerabilities?page_size=1');

    await page.goto('/cve-impact');
    await expect(page.getByRole('heading', { level: 1, name: 'CVE Impact Search' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Search' })).toBeDisabled();

    await page.getByPlaceholder(/Enter any id/).fill(vuln.vuln_id);
    await page.getByRole('button', { name: 'Search' }).click();
    await expect(page.locator('.result-count')).toBeVisible();
    const card = page.locator('.project-card').first();
    await expect(card).toBeVisible();

    await card.locator('.project-header').click();
    await expect(card.locator('.project-details')).toBeVisible();
    await page.locator('.sort-btn', { hasText: /name/i }).click();
    await expect(page.locator('.sort-btn.active')).toContainText(/name/i);

    await card.locator('.version-tag').first().click();
    await expect(page).toHaveURL(/\/sboms\/[0-9a-f-]{36}$/);
  });

  test('/cve-impact?cve= deep link searches immediately and also accepts an alias', async ({
    page,
  }) => {
    const vuln = await first<Vuln & { aliases: string[] }>(page, '/vulnerabilities?page_size=1');
    const alias = vuln.aliases?.find((a) => a !== vuln.vuln_id) ?? vuln.vuln_id;
    await page.goto(`/cve-impact?cve=${alias}`);
    await expect(page.locator('.project-card').first()).toBeVisible();
  });

  test('/vulnerabilities KEV filter updates URL/export link and renders KEV badges', async ({
    page,
  }) => {
    const status = await api<{ state: string }>(page, '/kev/status');
    expect(['ok', 'missing', 'disabled', 'sync_failed']).toContain(status.state);

    // Augment the first two live vulnerability rows with KEV metadata so badge
    // rendering is verified even when the demo stack has no KEV catalogue loaded.
    await page.route('**/api/v1/vulnerabilities**', async (route) => {
      const url = route.request().url();
      if (url.includes('/export')) {
        await route.continue();
        return;
      }
      const response = await route.fetch();
      const body = await response.json();
      if (Array.isArray(body.data) && body.data.length >= 2) {
        body.data[0] = {
          ...body.data[0],
          kev_listed: true,
          kev_ransomware: false,
          kev_date_added: '2021-12-10',
          kev_due_date: '2021-12-24',
          kev_required_action: 'Apply updates per vendor instructions.',
          kev_sources: ['cisa'],
        };
        body.data[1] = {
          ...body.data[1],
          kev_listed: true,
          kev_ransomware: true,
          kev_date_added: '2024-05-01',
          kev_due_date: '2024-05-22',
          kev_required_action: 'Apply mitigations.',
          kev_sources: ['cisa'],
        };
      }
      await route.fulfill({ response, json: body });
    });

    await page.goto('/vulnerabilities');
    const rows = page.locator('.vuln-row');
    await expect(rows.first()).toBeVisible();

    const firstBadge = rows.nth(0).locator('.kev-badge');
    await expect(firstBadge).toBeVisible();
    await expect(firstBadge).toHaveText('KEV');
    await expect(firstBadge).not.toHaveClass(/kev-ransomware/);
    await expect(firstBadge).toHaveAttribute('title', /Sources: CISA/);

    const secondBadge = rows.nth(1).locator('.kev-badge');
    await expect(secondBadge).toBeVisible();
    await expect(secondBadge).toHaveText('KEV · Ransomware');
    await expect(secondBadge).toHaveClass(/kev-ransomware/);
    await expect(secondBadge).toHaveAttribute('title', /Known ransomware campaign use/);

    // Selecting "KEV listed only" updates the URL and CSV export link.
    const kevSelect = page.getByLabel('CISA KEV filter');
    await kevSelect.selectOption('true');
    await expect(page).toHaveURL(/[?&]kev=true/);
    await expect(page.locator('.export-btn')).toHaveAttribute('href', /[?&]kev=true/);
    await expect(page.locator('.viewport')).not.toHaveClass(/stale/);

    // Resetting clears ?kev=true from the URL and export link.
    await kevSelect.selectOption('');
    await expect(page).not.toHaveURL(/[?&]kev=true/);
    await expect(page.locator('.export-btn')).not.toHaveAttribute('href', /[?&]kev=true/);

    // Deep-linking /vulnerabilities?kev=true pre-selects the KEV filter.
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await page.goto('/vulnerabilities?kev=true');
    await expect(page.getByLabel('CISA KEV filter')).toHaveValue('true');
    await expect(page.locator('.export-btn')).toHaveAttribute('href', /[?&]kev=true/);
  });

  test('/vulnerabilities Remediation SLA filter updates export link, renders SLA badges, and hides fixed overdue badges', async ({
    page,
  }) => {
    const policy = await api<{
      sla_days: { critical: number; high: number; medium: number; low: number };
    }>(page, '/remediation-policy');
    expect(policy.sla_days.critical).toBeGreaterThan(0);
    expect(policy.sla_days.low).toBeGreaterThan(0);

    await page.route('**/api/v1/vulnerabilities**', async (route) => {
      const url = route.request().url();
      if (url.includes('/export')) {
        await route.continue();
        return;
      }
      const response = await route.fetch();
      const body = await response.json();
      if (Array.isArray(body.data) && body.data.length >= 3) {
        body.data[0] = {
          ...body.data[0],
          sla_status: 'overdue',
          due_date: '2026-09-15',
          days_remaining: -5,
        };
        body.data[1] = {
          ...body.data[1],
          sla_status: 'open',
          due_date: '2026-12-20',
          days_remaining: 4,
        };
        body.data[2] = {
          ...body.data[2],
          sla_status: 'fixed',
          due_date: '2026-07-01',
          days_remaining: -164,
        };
      }
      await route.fulfill({ response, json: body });
    });

    await page.goto('/vulnerabilities');
    const rows = page.locator('.vuln-row');
    await expect(rows.first()).toBeVisible();

    const overdueBadge = rows.nth(0).locator('.sla-badge.sla-overdue');
    await expect(overdueBadge).toBeVisible();
    await expect(overdueBadge).toHaveText('5 days overdue');
    await expect(overdueBadge).toHaveAttribute('title', 'Target due date: 2026-09-15');

    const soonBadge = rows.nth(1).locator('.sla-badge.sla-soon');
    await expect(soonBadge).toBeVisible();
    await expect(soonBadge).toHaveText('in 4 days');

    // Fixed findings must not display an overdue SLA badge even with negative days_remaining.
    await expect(rows.nth(2).locator('.sla-badge')).toHaveCount(0);

    // Selecting "Overdue" updates the CSV export link and serves a valid CSV response.
    const statusSelect = page.getByLabel('Remediation SLA status filter');
    await statusSelect.selectOption('overdue');
    await expect(page.locator('.export-btn')).toHaveAttribute('href', /[?&]status=overdue/);
    await expect(page.locator('.viewport')).not.toHaveClass(/stale/);

    const exportHref = await page.locator('.export-btn').getAttribute('href');
    expect((await page.request.get(exportHref!)).ok()).toBeTruthy();

    // Resetting clears status= from the export link.
    await statusSelect.selectOption('');
    await expect(page.locator('.export-btn')).not.toHaveAttribute('href', /[?&]status=/);

    // Deep-linking /vulnerabilities?status=overdue pre-selects the SLA filter.
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await page.goto('/vulnerabilities?status=overdue');
    await expect(page.getByLabel('Remediation SLA status filter')).toHaveValue('overdue');
    await expect(page.locator('.export-btn')).toHaveAttribute('href', /[?&]status=overdue/);
  });
});
