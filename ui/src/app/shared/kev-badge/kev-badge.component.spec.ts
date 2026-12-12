import { TestBed } from '@angular/core/testing';
import { KevBadgeComponent, kevBadgeLabel, kevTooltip } from './kev-badge.component';

describe('KevBadgeComponent', () => {
  it('renders nothing when kev_listed is false or absent', () => {
    const fixture = TestBed.createComponent(KevBadgeComponent);
    fixture.componentInstance.vuln = { kev_listed: false };
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('.kev-badge')).toBeNull();
  });

  it('renders KEV badge and tooltip with dates and required action', () => {
    const fixture = TestBed.createComponent(KevBadgeComponent);
    fixture.componentInstance.vuln = {
      kev_listed: true,
      kev_date_added: '2021-12-10',
      kev_due_date: '2021-12-24',
      kev_ransomware: false,
      kev_required_action: 'Apply updates per vendor instructions.',
      kev_sources: ['cisa'],
    };
    fixture.detectChanges();

    const badge: HTMLElement | null = fixture.nativeElement.querySelector('.kev-badge');
    expect(badge).not.toBeNull();
    expect(badge?.textContent?.trim()).toBe('KEV');
    expect(badge?.classList.contains('kev-ransomware')).toBe(false);
    expect(badge?.getAttribute('title')).toContain('Due: 2021-12-24');
    expect(badge?.getAttribute('title')).toContain('Sources: CISA');
  });

  it('renders ransomware variant when kev_ransomware is true', () => {
    const fixture = TestBed.createComponent(KevBadgeComponent);
    fixture.componentInstance.vuln = {
      kev_listed: true,
      kev_ransomware: true,
      kev_due_date: '2024-05-22',
    };
    fixture.detectChanges();

    const badge: HTMLElement | null = fixture.nativeElement.querySelector('.kev-badge');
    expect(badge?.textContent?.trim()).toBe('KEV · Ransomware');
    expect(badge?.classList.contains('kev-ransomware')).toBe(true);
    expect(kevTooltip(fixture.componentInstance.vuln)).toContain('Known ransomware campaign use');
    expect(kevBadgeLabel({ kev_listed: false })).toBe('');
  });
});
