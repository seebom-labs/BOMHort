import { TestBed } from '@angular/core/testing';
import { SsvcBadgeComponent, ssvcTooltip } from './ssvc-badge.component';

describe('SsvcBadgeComponent', () => {
  it('formats tooltip with SSVC details and timestamp', () => {
    expect(ssvcTooltip({ ssvc_exploitation: '' })).toBe('');
    expect(ssvcTooltip({
      ssvc_exploitation: 'active',
      ssvc_automatable: 'yes',
      ssvc_technical_impact: 'total',
      ssvc_timestamp: '2024-04-02T04:00:23Z',
    })).toBe('SSVC Exploitation: active | Automatable: yes | Technical Impact: total | Updated: 2024-04-02T04:00:23Z');
  });

  it('renders badge when ssvc_exploitation is set', async () => {
    await TestBed.configureTestingModule({
      imports: [SsvcBadgeComponent],
    }).compileComponents();

    const fixture = TestBed.createComponent(SsvcBadgeComponent);
    fixture.componentInstance.vuln = { ssvc_exploitation: 'active', ssvc_timestamp: '2024-04-02T04:00:23Z' };
    fixture.detectChanges();
    const badge = fixture.nativeElement.querySelector('.ssvc-badge');
    expect(badge?.textContent?.trim()).toBe('SSVC: active');
    expect(badge?.classList.contains('ssvc-active')).toBe(true);
  });
});
