import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnChanges, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Subscription } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { CryptoAgility } from '../../core/crypto.models';

@Component({
  selector: 'app-crypto-agility',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section aria-label="Declared crypto agility indicators">
      <h3>Declared crypto agility indicators</h3>
      <p>These counts combine separate documents in the selected ownership and version scope, not runtime
        configuration or proof of crypto agility. Asset filters do not change these indicators.
        Suite categories can overlap; classical and PQC together
        do not establish a hybrid construction. Inspection may be incomplete.</p>
      <button *ngIf="!agility && !loading" type="button" (click)="load()">Load indicators</button>
      <p *ngIf="loading" role="status">Loading indicators…</p>
      <p *ngIf="error" role="alert">Could not load agility indicators.</p>
      <ng-container *ngIf="agility as indicators">
        <p>{{ indicators.suites }} declared suites: {{ indicators.suites_pqc }} reference PQC,
          {{ indicators.suites_hybrid }} explicitly reference a recognized hybrid algorithm,
          {{ indicators.suites_unresolved }} have unknown, ambiguous or no recognized references.</p>
        <p>{{ indicators.protocols_without_suite_indicators }} protocols lack recorded suite indicators;
          {{ indicators.algorithms_without_function }} algorithms do not declare a function.
          Older snapshots may require reinspection.</p>
        <h4>Distinct declared algorithm names by function (top 20)</h4>
        <p *ngIf="!indicators.functions.length">No functions declared.</p>
        <ul><li *ngFor="let item of indicators.functions">{{ item.function }}: {{ item.algorithms }}</li></ul>
      </ng-container>
    </section>
  `,
  styleUrls: ['./crypto.css'],
  styles: [`ul { margin: 0; padding-inline-start: 1.5rem; overflow-wrap: anywhere; }`],
})
export class CryptoAgilityComponent implements OnChanges, OnDestroy {
  @Input() project = '';
  @Input() version = '';
  @Input() historical = false;
  @Input() cluster = '';
  @Input() namespace = '';
  @Input() tag = '';
  agility: CryptoAgility | null = null;
  loading = false;
  error = false;
  private request: Subscription | null = null;

  constructor(private readonly api: ApiService, private readonly cdr: ChangeDetectorRef) {}

  ngOnChanges(): void {
    this.request?.unsubscribe();
    this.agility = null;
    this.loading = false;
    this.error = false;
  }

  load(): void {
    this.request?.unsubscribe();
    this.loading = true;
    this.error = false;
    this.request = this.api.getCryptoAgility({
      project: this.project, version: this.version, historical: this.historical,
      cluster: this.cluster, namespace: this.namespace, tag: this.tag,
    }).subscribe({
      next: agility => { this.agility = agility; this.loading = false; this.cdr.markForCheck(); },
      error: () => { this.error = true; this.loading = false; this.cdr.markForCheck(); },
    });
  }

  ngOnDestroy(): void {
    this.request?.unsubscribe();
  }
}
