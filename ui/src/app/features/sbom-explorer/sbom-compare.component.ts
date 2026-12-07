import { Component, OnInit, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { ApiService } from '../../core/api.service';
import { SBOMDiffResponse, SBOMListItem } from '../../core/api.models';

interface DiffRow {
  kind: 'added' | 'removed' | 'changed';
  name: string;
  detail: string;
  purl: string;
}

@Component({
  selector: 'app-sbom-compare',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, ScrollingModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="sbom-compare">
      <div class="compare-header">
        <h1>Compare SBOMs</h1>
        <a routerLink="/sboms" class="back-link">Back to SBOMs</a>
      </div>

      <div class="picker-bar">
        <label>
          <span>Base (A)</span>
          <select [(ngModel)]="sbomA" aria-label="Base SBOM">
            <option value="">Select SBOM A…</option>
            <option *ngFor="let s of sboms" [value]="s.sbom_id">{{ s.document_name }} ({{ s.document_version || s.sbom_id.slice(0, 8) }})</option>
          </select>
        </label>
        <label>
          <span>Target (B)</span>
          <select [(ngModel)]="sbomB" aria-label="Target SBOM">
            <option value="">Select SBOM B…</option>
            <option *ngFor="let s of sboms" [value]="s.sbom_id">{{ s.document_name }} ({{ s.document_version || s.sbom_id.slice(0, 8) }})</option>
          </select>
        </label>
        <button type="button" class="compare-btn" [disabled]="!sbomA || !sbomB || loading" (click)="runCompare()">
          {{ loading ? 'Comparing…' : 'Compare' }}
        </button>
      </div>

      <p *ngIf="error" class="state error">{{ error }}</p>

      <ng-container *ngIf="diff">
        <div class="summary-bar">
          <span class="badge added">+{{ diff.added.length }} added</span>
          <span class="badge removed">-{{ diff.removed.length }} removed</span>
          <span class="badge changed">~{{ diff.changed.length }} changed</span>
          <span class="badge unchanged">{{ diff.unchanged_count }} unchanged</span>
          <span *ngIf="diff.vulnerabilities" class="badge fixed">{{ diff.vulnerabilities.fixed.length }} vulns fixed</span>
        </div>

        <div class="divergence-section" *ngIf="diff.divergence.length > 0">
          <h2>Divergence Points</h2>
          <div class="divergence-list">
            <div *ngFor="let d of diff.divergence" class="div-chip">
              <strong>{{ d.name }}</strong>
              <span>depth {{ d.depth }} · {{ d.changed_count }} change(s)</span>
            </div>
          </div>
        </div>

        <cdk-virtual-scroll-viewport itemSize="48" class="viewport">
          <div *cdkVirtualFor="let row of rows" class="diff-row" [class]="'diff-row diff-' + row.kind">
            <span class="kind-pill">{{ row.kind }}</span>
            <strong class="pkg-name">{{ row.name }}</strong>
            <span class="pkg-detail">{{ row.detail }}</span>
            <code class="pkg-purl">{{ row.purl }}</code>
          </div>
        </cdk-virtual-scroll-viewport>
      </ng-container>
    </div>
  `,
  styles: [`
    .sbom-compare { padding: 24px; height: 100%; display: flex; flex-direction: column; }
    .compare-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 16px; }
    h1 { margin: 0; font-size: 1.1rem; font-weight: 700; }
    h2 { margin: 0 0 8px; font-size: 0.85rem; font-weight: 600; color: var(--text-secondary); }
    .back-link { font-size: 0.8rem; color: var(--text-secondary); text-decoration: none; }
    .picker-bar { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; margin-bottom: 16px; }
    .picker-bar label { display: flex; flex-direction: column; gap: 4px; font-size: 0.75rem; color: var(--text-secondary); }
    .picker-bar select { padding: 6px 8px; border: 1px solid var(--border); border-radius: 4px; background: var(--surface); color: var(--text); min-width: 220px; }
    .compare-btn { padding: 6px 14px; border: 1px solid var(--border); border-radius: 4px; background: var(--surface); color: var(--text); cursor: pointer; font-weight: 600; }
    .compare-btn:disabled { opacity: 0.5; cursor: default; }
    .summary-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .badge { padding: 3px 8px; border-radius: 3px; font-size: 0.75rem; font-weight: 600; }
    .badge.added { background: rgba(22, 163, 74, 0.14); color: #15803d; }
    .badge.removed { background: rgba(220, 38, 38, 0.14); color: #dc2626; }
    .badge.changed { background: rgba(234, 179, 8, 0.16); color: #b45309; }
    .badge.unchanged { background: rgba(128, 128, 128, 0.12); color: var(--text-muted); }
    .badge.fixed { background: rgba(37, 99, 235, 0.14); color: #1d4ed8; }
    .divergence-section { margin-bottom: 14px; }
    .divergence-list { display: flex; flex-wrap: wrap; gap: 8px; }
    .div-chip { padding: 4px 10px; border: 1px solid var(--border); border-radius: 4px; font-size: 0.75rem; display: flex; gap: 6px; }
    .viewport { flex: 1; min-height: 300px; border: 1px solid var(--border); border-radius: 4px; }
    .diff-row { display: flex; align-items: center; gap: 12px; padding: 0 12px; height: 48px; border-bottom: 1px solid var(--border); font-size: 0.8rem; }
    .diff-added { background: rgba(22, 163, 74, 0.05); }
    .diff-removed { background: rgba(220, 38, 38, 0.05); }
    .diff-changed { background: rgba(234, 179, 8, 0.06); }
    .kind-pill { text-transform: uppercase; font-size: 0.65rem; font-weight: 700; width: 64px; }
    .pkg-name { min-width: 140px; }
    .pkg-detail { min-width: 120px; color: var(--text-secondary); }
    .pkg-purl { font-size: 0.72rem; color: var(--text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .state.error { color: var(--severity-critical, #dc2626); font-size: 0.85rem; }
  `],
})
export class SbomCompareComponent implements OnInit {
  sboms: SBOMListItem[] = [];
  sbomA = '';
  sbomB = '';
  diff: SBOMDiffResponse | null = null;
  rows: DiffRow[] = [];
  loading = false;
  error = '';

  constructor(
    private readonly api: ApiService,
    private readonly route: ActivatedRoute,
    private readonly cdr: ChangeDetectorRef,
  ) {}

  ngOnInit(): void {
    this.sbomA = this.route.snapshot.queryParamMap.get('a') ?? '';
    this.sbomB = this.route.snapshot.queryParamMap.get('b') ?? '';

    this.api.getSboms(1, 200).subscribe({
      next: (res) => {
        this.sboms = res.data;
        this.cdr.markForCheck();
      },
      error: () => {},
    });

    if (this.sbomA && this.sbomB) {
      this.runCompare();
    }
  }

  runCompare(): void {
    if (!this.sbomA || !this.sbomB) return;
    this.loading = true;
    this.error = '';
    this.cdr.markForCheck();

    this.api.compareSBOMs(this.sbomA, this.sbomB).subscribe({
      next: (res) => {
        this.diff = res;
        this.rows = [
          ...res.added.map((p) => ({ kind: 'added' as const, name: p.name, detail: p.version || '—', purl: p.purl })),
          ...res.changed.map((c) => ({ kind: 'changed' as const, name: c.name, detail: `${c.old_version} → ${c.new_version}`, purl: c.new_purl })),
          ...res.removed.map((p) => ({ kind: 'removed' as const, name: p.name, detail: p.version || '—', purl: p.purl })),
        ];
        this.loading = false;
        this.cdr.markForCheck();
      },
      error: () => {
        this.error = 'Failed to compare the selected SBOMs.';
        this.loading = false;
        this.cdr.markForCheck();
      },
    });
  }
}
