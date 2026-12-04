import { OSVStatus } from '../core/api.models';
import { formatAge, osvSummary } from './osv-status';

const snapshot = { id: '0123456789abcdef0123', created_at: '2026-11-26T00:00:00Z', global: false, ecosystems: ['Debian', 'npm'], records: 150 };

describe('osv-status', () => {
  it('reports nothing in remote mode', () => {
    expect(osvSummary({ mode: 'remote', stale: false })).toBeNull();
  });

  it('formats ages', () => {
    expect(formatAge(12)).toBe('12 s');
    expect(formatAge(600)).toBe('10 min');
    expect(formatAge(5 * 3600)).toBe('5 h');
    expect(formatAge(72 * 3600)).toBe('3 d');
  });

  it('describes a healthy snapshot', () => {
    const s = osvSummary({ mode: 'local', state: 'ok', snapshot, age_seconds: 7200, stale: false })!;
    expect(s.level).toBe('ok');
    expect(s.text).toContain('Debian, npm');
    expect(s.text).toContain('2 h ago');
  });

  it('never presents a missing or failed snapshot as fine', () => {
    expect(osvSummary({ mode: 'local', state: 'missing', stale: false })!.level).toBe('error');
    const failed = osvSummary({
      mode: 'local', state: 'sync_failed', snapshot, age_seconds: 30 * 3600, stale: false,
      sync: { last_attempt_at: '2026-11-27T00:00:00Z', last_result: 'failed', last_error: 'ecosystem npm: download failed: HTTP 503' },
    })!;
    expect(failed.level).toBe('error');
    expect(failed.detail).toContain('HTTP 503');
  });

  it('lists the reasons of an incomplete evaluation, most frequent first', () => {
    const status: OSVStatus = {
      mode: 'local', state: 'incomplete', snapshot, age_seconds: 60, stale: false,
      coverage: {
        at: '2026-11-27T00:00:00Z', snapshot_id: snapshot.id, checked: 100, incomplete: 9,
        reasons: { 'missing-release': 2, 'unsupported-ecosystem': 7 }, missing_ecosystems: [],
      },
    };
    const s = osvSummary(status)!;
    expect(s.level).toBe('warning');
    expect(s.text).toContain('9 of 100 packages');
    expect(s.detail).toBe('7 no OSV ecosystem, 2 distro release unknown');
  });

  it('says how much older than allowed a stale snapshot is', () => {
    const s = osvSummary({ mode: 'local', state: 'stale', snapshot: { ...snapshot, global: true }, age_seconds: 72 * 3600, max_age_seconds: 48 * 3600, stale: true })!;
    expect(s.level).toBe('warning');
    expect(s.text).toContain('all ecosystems');
    expect(s.text).toContain('3 d ago');
    expect(s.text).toContain('configured 2 d');
  });
});
