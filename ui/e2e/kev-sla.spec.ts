import { test, expect } from './fixtures';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';

const repoRoot = resolve(__dirname, '../..');

function clickhouse(query: string): void {
  execFileSync('docker', ['compose', 'exec', '-T', 'clickhouse', 'clickhouse-client',
    '--database=bomhort', '--query', query], { cwd: repoRoot, stdio: 'pipe' });
}

test('KEV deadline reaches the badge through the live API', async ({ page }, testInfo) => {
  const id = randomUUID();
  const project = `kev-sla-ui-${id.slice(0, 8)}`;
  const source = `kev-sla-ui-${id}`;
  const purl = `pkg:golang/example.com/${project}@v1`;
  const due = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString().slice(0, 10);

  try {
    clickhouse(`INSERT INTO sboms (sbom_id, source_file, spdx_version, document_name,
      sha256_hash, creation_date, project) SELECT toUUID('${id}'), '${source}.spdx.json',
      'SPDX-2.3', '${project}', '${'a'.repeat(64)}', now(), '${project}'`);
    clickhouse(`INSERT INTO vulnerabilities (sbom_id, source_file, purl, vuln_id, aliases,
      severity, summary, discovered_at) SELECT toUUID('${id}'), '${source}.spdx.json',
      '${purl}', 'GHSA-889-ui', [' cve-2099-88999 '], 'CRITICAL',
      'Live KEV deadline check', now() - INTERVAL 5 DAY`);
    clickhouse(`INSERT INTO kev_catalog (source, cve_id, due_date, fetched_at)
      SELECT '${source}', 'CVE-2099-88999', toDate('${due}'), now()`);

    await page.goto(`/vulnerabilities?project=${project}&status=overdue`);
    await expect(page.locator('.vuln-row')).toHaveCount(1);
    await expect(page.locator('.vuln-row')).toContainText('GHSA-889-ui');
    await expect(page.locator('.sla-badge')).toHaveAttribute('title',
      `Target due date: ${due} (KEV deadline, earlier than SLA target)`);
    await testInfo.attach('Live KEV badge, light', {
      body: await page.screenshot({ fullPage: true }), contentType: 'image/png',
    });
    await page.locator('.theme-toggle').click();
    await testInfo.attach('Live KEV badge, dark', {
      body: await page.screenshot({ fullPage: true }), contentType: 'image/png',
    });
  } finally {
    clickhouse(`ALTER TABLE vulnerabilities DELETE WHERE sbom_id = toUUID('${id}') SETTINGS mutations_sync = 1`);
    clickhouse(`ALTER TABLE sboms DELETE WHERE sbom_id = toUUID('${id}') SETTINGS mutations_sync = 1`);
    clickhouse(`ALTER TABLE kev_catalog DELETE WHERE source = '${source}' SETTINGS mutations_sync = 1`);
  }
});

test('KEV override tooltip identifies the winning deadline in a mocked list', async ({ page }) => {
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
