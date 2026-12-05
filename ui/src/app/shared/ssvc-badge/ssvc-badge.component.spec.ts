import { TestBed } from '@angular/core/testing';
import { describe, expect, it, beforeEach } from 'vitest';
import { SsvcBadgeComponent, formatSSVC } from './ssvc-badge.component';

describe('formatSSVC', () => {
  it('formats CISA SSVC decision points and timestamp', () => {
    const out = formatSSVC({
      ssvc_decision: 'Act',
      ssvc_exploitation: 'active',
      ssvc_automatable: 'yes',
      ssvc_technical_impact: 'total',
      ssvc_timestamp: '2026-10-01T12:00:00Z',
    });
    expect(out).toEqual({
      label: 'Act',
      tierClass: 'ssvc-act',
      title: 'SSVC (Decision: Act · Exploitation: active · Automatable: yes · Technical Impact: total · Assessed: 2026-10-01T12:00:00Z)',
    });
  });

  it('returns null when no SSVC data exists', () => {
    expect(formatSSVC(undefined)).toBeNull();
    expect(formatSSVC({})).toBeNull();
  });
});

describe('SsvcBadgeComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({ imports: [SsvcBadgeComponent] }).compileComponents();
  });

  it('renders badge with tier class and tooltip timestamp', () => {
    const fixture = TestBed.createComponent(SsvcBadgeComponent);
    fixture.componentInstance.vuln = {
      ssvc_decision: 'Attend',
      ssvc_exploitation: 'active',
      ssvc_automatable: 'no',
      ssvc_technical_impact: 'total',
      ssvc_timestamp: '2026-10-01T12:00:00Z',
    };
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    const badge = el.querySelector('.ssvc-badge') as HTMLElement;
    expect(badge.textContent?.trim()).toBe('SSVC: Attend');
    expect(badge.classList.contains('ssvc-attend')).toBe(true);
    expect(badge.getAttribute('title')).toContain('Assessed: 2026-10-01T12:00:00Z');
  });

  it('renders nothing when SSVC is absent', () => {
    const fixture = TestBed.createComponent(SsvcBadgeComponent);
    fixture.componentInstance.vuln = {};
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.ssvc-badge')).toBeNull();
  });
});
