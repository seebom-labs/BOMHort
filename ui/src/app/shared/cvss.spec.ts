import { cvssTooltip, formatSeverityBadge, hasCvssScore } from './cvss';

describe('CVSS formatting helpers (#408)', () => {
  it('recognises known scores including 0.0 when cvss_version is set', () => {
    expect(hasCvssScore({ cvss_score: 9.8, cvss_version: '3.1' })).toBe(true);
    expect(hasCvssScore({ cvss_score: 0, cvss_version: '3.1' })).toBe(true);
    expect(hasCvssScore({ cvss_score: 0 })).toBe(false);
    expect(hasCvssScore({})).toBe(false);
  });

  it('formats severity badge with score prefix when known', () => {
    expect(formatSeverityBadge({ severity: 'CRITICAL', cvss_score: 9.8, cvss_version: '3.1' })).toBe('9.8 · CRITICAL');
    expect(formatSeverityBadge({ severity: 'LOW', cvss_score: 0, cvss_version: '3.1' })).toBe('0.0 · LOW');
    expect(formatSeverityBadge({ severity: 'HIGH' })).toBe('HIGH');
  });

  it('formats tooltip with version and vector or score fallback', () => {
    expect(
      cvssTooltip({
        severity: 'CRITICAL',
        cvss_score: 9.8,
        cvss_version: '3.1',
        cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      }),
    ).toBe('CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(cvssTooltip({ severity: 'HIGH', cvss_score: 8.7, cvss_version: '4.0' })).toBe('CVSS 4.0: 8.7');
    expect(cvssTooltip({ severity: 'MEDIUM' })).toBe('');
  });
});
