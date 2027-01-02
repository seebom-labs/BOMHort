import { Component, OnInit, OnDestroy, ChangeDetectionStrategy, ChangeDetectorRef } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ActivatedRoute, RouterModule } from '@angular/router';
import { ScrollingModule } from '@angular/cdk/scrolling';
import { ApiService } from '../../core/api.service';
import {
  SBOMDetail,
  VulnerabilityListItem,
  SBOMLicenseBreakdownItem,
  DependencyNode,
  DependencyScope,
  ArchivedPackageInfo,
  VEXStatementItem,
} from '../../core/api.models';
import { forkJoin, of, Subject, Subscription } from 'rxjs';
import { catchError, finalize, takeUntil } from 'rxjs/operators';
import { CryptoDocument } from '../../core/crypto.models';
import { DocumentCryptoComponent } from './document-crypto.component';
import { licenseSourceTooltip } from '../../shared/license-source';
import { scopeOf } from '../../shared/dependency-scope';
import { ScopeBadgeComponent } from '../../shared/scope-badge/scope-badge.component';
import { ScopeMatrixComponent } from '../../shared/scope-matrix/scope-matrix.component';
import { VulnAliasesComponent } from '../../shared/vuln-aliases/vuln-aliases.component';
import { AdvisoryBadgeComponent } from '../../shared/advisory-badge/advisory-badge.component';
import { ExploitBadgeComponent } from '../../shared/exploit-badge/exploit-badge.component';
import { KevBadgeComponent } from '../../shared/kev-badge/kev-badge.component';
import { primaryVulnId } from '../../shared/vuln-identity';
import { cvssTooltip, formatSeverityBadge } from '../../shared/cvss';

type Tab = 'vulns' | 'licenses' | 'deps' | 'vex' | 'crypto';

@Component({
  selector: 'app-sbom-detail',
  standalone: true,
  imports: [CommonModule, ScrollingModule, RouterModule, ScopeBadgeComponent, VulnAliasesComponent, ExploitBadgeComponent, KevBadgeComponent, ScopeMatrixComponent, AdvisoryBadgeComponent, DocumentCryptoComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="sbom-detail" *ngIf="detail">
      <div class="header">
        <a routerLink="/sboms" class="back">← Back</a>
        <h1>{{ detail.document_name || detail.source_file }}</h1>
        <span class="product-version" *ngIf="detail.document_version" [title]="'Product version: ' + detail.document_version">{{ detail.document_version }}</span>
        <span class="badge">{{ detail.spdx_version }}</span>
        <span class="badge origin-badge" *ngIf="detail.origin" [title]="'Origin: ' + detail.origin">{{ detail.origin }}</span>
        <span class="badge" *ngIf="crypto">{{ crypto.inspected ? 'Crypto inspected: ' + (crypto.total | number) + ' assets' : 'Crypto not inspected' }}</span>
        <button class="download-btn" title="Download original document" (click)="downloadSbom()">⬇ Download</button>
        <a class="download-btn" title="Download attribution NOTICE file" [href]="getNoticeUrl()" download>📄 NOTICE</a>
      </div>

      <div class="source-row" *ngIf="detail.source_repo || detail.source_ref">
        <span class="source-label">Source:</span>
        <a *ngIf="detail.source_repo && isUrl(detail.source_repo)"
           [href]="detail.source_repo" target="_blank" rel="noopener" class="source-link">
          {{ detail.source_repo }} <span class="link-icon">↗</span>
        </a>
        <span *ngIf="detail.source_repo && !isUrl(detail.source_repo)" class="source-value">{{ detail.source_repo }}</span>
        <span *ngIf="detail.source_ref" class="source-ref" title="Source ref (branch, tag or commit)">@ {{ detail.source_ref }}</span>
      </div>

      <div class="image-row" *ngIf="detail.image_ref || detail.image_digest || detail.attestation_predicate">
        <span class="image-label" *ngIf="detail.image_ref || detail.image_digest">Image:</span>
        <span *ngIf="detail.image_ref" class="image-ref">{{ detail.image_ref }}</span>
        <code *ngIf="detail.image_digest" class="image-digest" [title]="detail.image_digest">{{ detail.image_digest }}</code>
        <span *ngIf="detail.attestation_predicate" class="att-predicate" title="Attestation predicateType">{{ detail.attestation_predicate }}</span>
        <span *ngIf="detail.builder_id" class="att-builder" title="SLSA builder ID">Builder: {{ detail.builder_id }}</span>
        <span *ngIf="detail.attestation_predicate" class="att-badge" [class.att-verified]="detail.attestation_verified">
          {{ detail.attestation_verified ? 'Verified' : 'Unverified' }}
        </span>
      </div>

      <div class="source-row" *ngIf="detail.workload_name">
        <span class="source-label">Workload:</span>
        <span class="source-value">{{ detail.workload_kind ? detail.workload_kind + '/' : '' }}{{ detail.workload_name }}</span>
        <span *ngIf="detail.workload_uid" class="source-ref" [title]="'UID: ' + detail.workload_uid">({{ detail.workload_uid }})</span>
      </div>

      <div class="stats-row">
        <div class="stat"><strong>{{ detail.package_count | number }}</strong> packages</div>
        <div class="stat"><strong>{{ detail.vuln_count | number }}</strong> vulnerabilities</div>
        <div class="stat critical" *ngIf="detail.critical_vulns">{{ detail.critical_vulns | number }} critical</div>
        <div class="stat high" *ngIf="detail.high_vulns">{{ detail.high_vulns | number }} high</div>
        <div class="stat medium" *ngIf="detail.medium_vulns">{{ detail.medium_vulns | number }} medium</div>
        <div class="stat low" *ngIf="detail.low_vulns">{{ detail.low_vulns | number }} low</div>
        <div class="stat quality" *ngIf="detail.quality_score !== undefined" [class.good]="detail.quality_score >= 80" [class.fair]="detail.quality_score >= 60 && detail.quality_score < 80" [class.poor]="detail.quality_score < 60">
          <strong>{{ detail.quality_score }}/100</strong> quality
        </div>
      </div>

      <div class="quality-flags-row" *ngIf="detail.quality_flags && detail.quality_flags.length > 0">
        <span class="flags-label">Quality Deductions:</span>
        <span class="quality-flag-tag" *ngFor="let flag of detail.quality_flags">{{ flag }}</span>
      </div>

      <div class="scope-section" *ngIf="detail.vuln_count">
        <h3>Vulnerabilities by Dependency Scope</h3>
        <app-scope-matrix [breakdown]="detail.scope_breakdown" />
      </div>

      <div class="tabs">
        <button *ngIf="crypto?.inspected" [class.active]="activeTab === 'crypto'" (click)="selectTab('crypto')">
          Cryptography ({{ crypto!.total | number }})
        </button>
        <button [class.active]="activeTab === 'vulns'" (click)="selectTab('vulns')">
          Vulnerabilities ({{ vulns.length | number }})
        </button>
        <button [class.active]="activeTab === 'licenses'" (click)="selectTab('licenses')">
          Licenses ({{ licenses.length | number }})
        </button>
        <button [class.active]="activeTab === 'deps'" (click)="selectTab('deps')">
          Dependencies ({{ flatDeps.length | number }})
        </button>
        <button [class.active]="activeTab === 'vex'" (click)="selectTab('vex')">
          VEX ({{ vexStatements.length | number }})
        </button>
      </div>

      <div *ngIf="cryptoError" role="alert" class="crypto-error">Could not load this document's cryptography information. <button (click)="loadCrypto(cryptoRequestedPage, !crypto)">Retry</button></div>
      <div *ngIf="activeTab === 'crypto' && crypto" class="tab-content crypto-content">
        <p *ngIf="cryptoLoading" role="status">Loading cryptography…</p>
        <app-document-crypto [document]="crypto" />
        <div class="crypto-pages" *ngIf="crypto.total > crypto.page_size">
          <button type="button" (click)="loadCrypto(crypto.page - 1)" [disabled]="cryptoLoading || crypto.page <= 1">Previous</button>
          <span>Page {{ crypto.page | number }}</span>
          <button type="button" (click)="loadCrypto(crypto.page + 1)" [disabled]="cryptoLoading || crypto.page * crypto.page_size >= crypto.total">Next</button>
        </div>
      </div>

      <!-- Vulnerabilities Tab -->
      <div *ngIf="activeTab === 'vulns'" class="tab-content">
        <p *ngIf="!vulns.length">No vulnerability findings are available for this document.</p>
        <cdk-virtual-scroll-viewport itemSize="56" class="viewport">
          <div *cdkVirtualFor="let vuln of vulns; trackBy: trackByVuln" class="vuln-row">
            <span class="severity-badge" [class]="'sev-' + vuln.severity.toLowerCase()" [title]="cvssTooltip(vuln)">{{ formatSeverityBadge(vuln) }}</span>
            <div class="vuln-info">
              <span class="id-line">
                <a [routerLink]="['/cve-impact']" [queryParams]="{vuln: vulnLabel(vuln)}" class="vuln-id">
                  {{ vulnLabel(vuln) }}
                </a>
                <app-vuln-aliases [vuln]="vuln"></app-vuln-aliases>
              <app-advisory-badge [vuln]="vuln"></app-advisory-badge>
              <app-kev-badge [vuln]="vuln"></app-kev-badge>
              <app-exploit-badge [vuln]="vuln"></app-exploit-badge>
              </span>
              <span class="summary">{{ vuln.summary }}</span>
            </div>
            <span class="vex-badge" *ngIf="vuln.vex_status" [class]="'vex-' + vuln.vex_status">
              {{ vuln.vex_status | titlecase }}
            </span>
            <span class="reachability-badge" *ngIf="vuln.reachability && vuln.reachability !== 'unknown'"
                  [class.reachability-reachable]="vuln.reachability === 'reachable'"
                  [class.reachability-not-reachable]="vuln.reachability === 'not_reachable'"
                  [title]="reachabilityTooltip(vuln)">
              {{ vuln.reachability === 'reachable' ? 'REACHABLE' : 'NOT REACHABLE' }}
            </span>
            <app-scope-badge [scope]="vuln.dependency_scope" [depth]="vuln.dependency_depth" [reason]="vuln.scope_reason"></app-scope-badge>
            <span class="purl">{{ vuln.purl }}</span>
          </div>
        </cdk-virtual-scroll-viewport>
      </div>

      <!-- Licenses Tab -->
      <div *ngIf="activeTab === 'licenses'" class="tab-content">
        <div class="license-summary">
          <div class="license-summary-item permissive-bg">
            <span class="license-summary-count">{{ getLicenseCategoryCount('permissive') }}</span>
            <span class="license-summary-label">Permissive</span>
          </div>
          <div class="license-summary-item copyleft-bg">
            <span class="license-summary-count">{{ getLicenseCategoryCount('copyleft') }}</span>
            <span class="license-summary-label">Copyleft</span>
          </div>
          <div class="license-summary-item unapproved-bg" title="Declared license that is not on the policy allow-list">
            <span class="license-summary-count">{{ getLicenseCategoryCount('unapproved') }}</span>
            <span class="license-summary-label">Not Approved</span>
          </div>
          <div class="license-summary-item unknown-bg" title="No license information in the SBOM (NOASSERTION / NONE)">
            <span class="license-summary-count">{{ getLicenseCategoryCount('unknown') }}</span>
            <span class="license-summary-label">Unknown</span>
          </div>
        </div>

        <div class="license-list">
          <div *ngFor="let lic of licenses; trackBy: trackByLicense"
               class="license-row"
               [class]="getLicenseCardClass(lic)"
               [class.expanded]="expandedLicense === lic.license_id">

            <div class="lic-header" (click)="toggleLicense(lic.license_id)">
              <span class="lic-toggle">{{ expandedLicense === lic.license_id ? '▾' : '▸' }}</span>
              <span class="lic-id" *ngIf="!isUrl(lic.license_id)">{{ lic.license_id || 'Unknown' }}</span>
              <a *ngIf="isUrl(lic.license_id)"
                 [href]="lic.license_id" target="_blank" rel="noopener"
                 class="lic-id lic-id-link"
                 (click)="$event.stopPropagation()">
                {{ extractLicenseLabel(lic.license_id) }}
                <span class="link-icon">↗</span>
              </a>
              <span class="lic-cat-badge" [class]="'cat-badge-' + lic.category">{{ lic.category }}</span>
              <span class="lic-exempted-badge" *ngIf="lic.exempted_packages?.length"
                    [title]="lic.exemption_reason || 'Approved exception'">
                ✓ Exempted
              </span>
              <span class="lic-count">{{ lic.package_count | number }} {{ lic.package_count === 1 ? 'package' : 'packages' }}</span>
            </div>

            <div class="lic-body" *ngIf="expandedLicense === lic.license_id">
              <div class="lic-exemption-note" *ngIf="lic.exemption_reason">
                <span class="exemption-icon">✓</span>
                {{ lic.exemption_reason }}
              </div>

              <div class="lic-url-row" *ngIf="isUrl(lic.license_id)">
                <span class="lic-url-label">License URL:</span>
                <a [href]="lic.license_id" target="_blank" rel="noopener" class="lic-url-link">
                  {{ lic.license_id }}
                </a>
              </div>

              <div class="lic-pkg-section" *ngIf="lic.packages?.length">
                <h4 class="lic-pkg-title">Packages ({{ lic.packages.length | number }})</h4>
                <div class="lic-pkg-list">
                  <div *ngFor="let pkg of lic.packages" class="lic-pkg-item">
                    <app-scope-badge *ngIf="lic.package_scopes" [scope]="packageScope(lic, pkg)"></app-scope-badge>
                    <a *ngIf="isUrl(pkg)" [href]="pkg" target="_blank" rel="noopener" class="lic-pkg-link">
                      {{ extractPackageLabel(pkg) }} <span class="link-icon">↗</span>
                    </a>
                    <span *ngIf="!isUrl(pkg)" class="lic-pkg-name">{{ pkg }}</span>
                  </div>
                </div>
              </div>

              <div class="lic-pkg-section" *ngIf="lic.exempted_packages?.length">
                <h4 class="lic-pkg-title exempted-title">Exempted Packages ({{ lic.exempted_packages!.length | number }})</h4>
                <div class="lic-pkg-list">
                  <div *ngFor="let pkg of lic.exempted_packages" class="lic-pkg-item exempted">
                    <app-scope-badge *ngIf="lic.package_scopes" [scope]="packageScope(lic, pkg)"></app-scope-badge>
                    <a *ngIf="isUrl(pkg)" [href]="pkg" target="_blank" rel="noopener" class="lic-pkg-link exempted-link">
                      {{ extractPackageLabel(pkg) }} <span class="link-icon">↗</span>
                    </a>
                    <span *ngIf="!isUrl(pkg)" class="lic-pkg-name">{{ pkg }}</span>
                  </div>
                </div>
              </div>

              <p class="lic-no-packages" *ngIf="!lic.packages?.length && !lic.exempted_packages?.length">
                No individual package details available.
              </p>
            </div>
          </div>
        </div>
      </div>

      <!-- Dependencies Tab -->
      <div *ngIf="activeTab === 'deps'" class="tab-content">
        <div class="dep-table-header">
          <span class="dep-col-name">Package</span>
          <span class="dep-col-scope">Scope</span>
          <span class="dep-col-version">Version</span>
          <span class="dep-col-license">License</span>
        </div>
        <cdk-virtual-scroll-viewport itemSize="44" class="viewport">
          <div *cdkVirtualFor="let node of flatDeps; trackBy: trackByDep" class="dep-row"
               [style.padding-left.px]="12 + node.level * 24">
            <span class="dep-name" [title]="node.purl || node.name">
              {{ node.name }}
              <span class="archived-tag" *ngIf="isArchivedPurl(node.purl)" title="This package uses an archived GitHub repository"> ARCHIVED</span>
            </span>
            <span class="dep-scope"><app-scope-badge [scope]="node.scope" [depth]="node.depth"></app-scope-badge></span>
            <span class="dep-version">{{ node.version }}</span>
            <span class="dep-license"
                  [title]="node.licenseTitle"
                  [class.copyleft]="isCopyleft(node.license) && !isExemptedLicense(node.license)"
                  [class.exempted]="isCopyleft(node.license) && isExemptedLicense(node.license)">
              {{ node.license || '—' }}
              <span class="dep-exempted-tag" *ngIf="isCopyleft(node.license) && isExemptedLicense(node.license)">✓</span>
            </span>
          </div>
        </cdk-virtual-scroll-viewport>
      </div>

      <!-- VEX Tab (#350): every statement scoped to this SBOM; unscoped
           statements apply to no SBOM and are not listed here. -->
      <div *ngIf="activeTab === 'vex'" class="tab-content vex-content">
        <p class="vex-empty" *ngIf="!vexStatements.length">
          No VEX statements apply to this SBOM. Upload one with
          <code>POST /api/v1/sboms/upload?sbom_id={{ detail.sbom_id }}</code>.
        </p>
        <div class="vex-list" *ngIf="vexStatements.length">
          <div *ngFor="let stmt of vexStatements; trackBy: trackByVexStmt" class="vex-row">
            <div class="vex-row-head">
              <span class="vex-status-badge" [class]="'vexs-' + stmt.status">{{ stmt.status | titlecase }}</span>
              <a [routerLink]="['/cve-impact']" [queryParams]="{vuln: vulnLabel(stmt)}" class="vex-vuln-id">
                {{ vulnLabel(stmt) }}
              </a>
              <app-vuln-aliases [vuln]="stmt"></app-vuln-aliases>
              <span class="vex-origin-badge" *ngIf="isAutomated(stmt)" title="Produced by tooling">automated</span>
              <span class="vex-ts">{{ stmt.vex_timestamp | date: 'medium' }}</span>
            </div>
            <div class="vex-row-body">
              <span class="vex-purl" [title]="stmt.product_purl">{{ stmt.product_purl }}</span>
              <span class="vex-just" *ngIf="stmt.justification">{{ stmt.justification }}</span>
            </div>
            <div class="vex-row-notes" *ngIf="stmt.status_notes || stmt.impact_statement">
              {{ stmt.status_notes || stmt.impact_statement }}
            </div>
            <div class="vex-row-meta" *ngIf="stmt.author || stmt.tooling">
              <span *ngIf="stmt.author">{{ stmt.author }}</span>
              <span *ngIf="stmt.tooling" class="vex-tooling">{{ stmt.tooling }}</span>
            </div>
          </div>
        </div>
      </div>
    </div>

    <p *ngIf="!detail" class="loading">Loading SBOM details...</p>
  `,
  styles: [`
    .sbom-detail { padding: 24px; height: 100%; display: flex; flex-direction: column; }
    .header { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; margin-bottom: 16px; }
    .back { color: var(--accent); text-decoration: none; font-size: 0.8rem; font-weight: 500; }
    h1 { margin: 0; flex: 1; font-size: 1.1rem; font-weight: 700; letter-spacing: -0.02em; }
    .badge { background: var(--bg); color: var(--text-secondary); padding: 3px 8px; border-radius: 2px; font-size: 0.7rem; font-weight: 500; }
    .origin-badge { background: rgba(147, 51, 234, 0.12); color: #a855f7; }
    .product-version { color: var(--text-secondary); font-size: 0.95rem; font-weight: 600; }
    .download-btn {
      background: none; border: 1px solid var(--border); border-radius: 4px;
      cursor: pointer; padding: 5px 12px; font-size: 0.75rem; color: var(--text-secondary);
      font-family: inherit; font-weight: 500; transition: all 0.15s;
    }
    .download-btn:hover { border-color: var(--accent); color: var(--accent); }
    .source-row {
      display: flex; align-items: center; gap: 8px; margin: -8px 0 12px;
      font-size: 0.75rem; overflow: hidden;
    }
    .source-label { color: var(--text-secondary); font-weight: 500; flex-shrink: 0; }
    .source-link {
      color: var(--accent); text-decoration: none; font-family: monospace; font-size: 0.72rem;
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
      display: inline-flex; align-items: center; gap: 4px;
    }
    .source-link:hover { text-decoration: underline; }
    .source-value { font-family: monospace; font-size: 0.72rem; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .source-ref {
      font-family: monospace; font-size: 0.7rem; color: var(--text-secondary);
      background: var(--bg); border: 1px solid var(--border); border-radius: 2px;
      padding: 1px 6px; flex-shrink: 0; cursor: help;
    }
    .image-row {
      display: flex; align-items: center; gap: 8px; margin: -6px 0 12px;
      font-size: 0.75rem; overflow: hidden;
    }
    .image-label { color: var(--text-secondary); font-weight: 500; flex-shrink: 0; }
    .image-ref { font-family: monospace; font-size: 0.72rem; color: var(--text); }
    .image-digest {
      font-family: monospace; font-size: 0.68rem; color: var(--text-secondary);
      background: var(--bg); border: 1px solid var(--border); border-radius: 2px;
      padding: 1px 6px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .att-predicate, .att-builder { font-size: 0.72rem; color: var(--text-secondary); }
    .att-badge { padding: 1px 6px; border-radius: 3px; font-size: 0.68rem; font-weight: 600; background: var(--severity-medium-bg, rgba(234, 179, 8, 0.14)); color: var(--severity-medium, #b45309); }
    .att-badge.att-verified { background: var(--severity-low-bg, rgba(22, 163, 74, 0.14)); color: var(--severity-low, #15803d); }
    .stats-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    .stat { background: var(--surface-alt); padding: 6px 14px; border-radius: 2px; font-size: 0.8rem; border: 1px solid var(--border); }
    .stat.quality.good { border-color: var(--status-success); color: var(--status-success); }
    .stat.quality.fair, .medium { border-color: var(--status-warning); color: var(--status-warning); }
    .stat.quality.poor, .critical { border-color: var(--severity-critical); color: var(--severity-critical); }
    .quality-flags-row {
      display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin: -8px 0 16px;
      font-size: 0.72rem;
    }
    .flags-label { color: var(--text-secondary); font-weight: 600; }
    .quality-flag-tag {
      background: var(--severity-low-bg); color: var(--text-secondary);
      border: 1px dashed var(--border); border-radius: 2px; padding: 2px 6px;
      font-family: monospace; font-size: 0.68rem;
    }
    .high { color: var(--severity-high); }
    .low { color: var(--text-secondary); }
    .scope-section { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 14px 16px; margin-bottom: 16px; }
    .scope-section h3 { margin: 0 0 10px; font-size: 0.9rem; font-weight: 600; }
    .tabs { display: flex; gap: 2px; margin-bottom: 16px; border-bottom: 1px solid var(--border); overflow-x: auto; flex-shrink: 0; }
    .tabs button {
      padding: 8px 18px; border: none; background: transparent; cursor: pointer;
      font-size: 0.8rem; border-radius: 0; transition: all 0.15s;
      font-family: inherit; color: var(--text-secondary); font-weight: 500;
      border-bottom: 2px solid transparent; margin-bottom: -1px; white-space: nowrap;
    }
    .tabs button.active { color: var(--text); border-bottom-color: var(--accent); }
    .tab-content { flex: 1; min-height: 0; }
    .viewport { height: 100%; min-height: 400px; }
    .vuln-row {
      height: 52px; display: flex; align-items: center; gap: 12px; padding: 0 12px;
      border-bottom: 1px solid var(--border);
    }
    .severity-badge {
      padding: 2px 7px; border-radius: 2px; font-size: 0.65rem; font-weight: 600;
      text-transform: uppercase; min-width: 100px; text-align: center; letter-spacing: 0.03em; white-space: nowrap;
    }
    .sev-critical, .reachability-reachable { background: var(--severity-critical-bg); color: var(--severity-critical); }
    .sev-high { background: var(--severity-high-bg); color: var(--severity-high); }
    .sev-medium { background: var(--severity-high-bg); color: var(--status-warning); }
    .sev-low { background: var(--bg); color: var(--text-secondary); }
    .vuln-info { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
    .id-line { display: flex; align-items: center; gap: 8px; min-width: 0; }
    .vuln-id { font-weight: 600; font-size: 0.8rem; color: var(--accent); text-decoration: none; }
    .summary { color: var(--text-secondary); font-size: 0.75rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .vex-badge { padding: 2px 6px; border-radius: 2px; font-size: 0.6rem; font-weight: 600; }
    .vex-not_affected, .reachability-not-reachable { background: var(--status-success-bg); color: var(--status-success); }
    .vex-fixed { background: var(--status-info-bg); color: var(--accent-hover); }
    .reachability-badge {
      padding: 2px 6px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      text-transform: uppercase; min-width: 90px; text-align: center; letter-spacing: 0.02em;
    }
    .purl { color: var(--text-secondary); font-size: 0.7rem; max-width: 200px; overflow: hidden; text-overflow: ellipsis; }
    .license-summary { display: flex; gap: 8px; margin-bottom: 16px; }
    .license-summary-item {
      flex: 1; display: flex; flex-direction: column; align-items: center; gap: 2px;
      padding: 12px; border-radius: 4px; border: 1px solid var(--border);
    }
    .license-summary-count { font-size: 1.25rem; font-weight: 700; color: var(--text); }
    .license-summary-label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-secondary); font-weight: 500; }
    .permissive-bg, .unknown-bg { background: var(--surface-alt); }
    .copyleft-bg { background: var(--severity-critical-bg); }
    .unapproved-bg { background: var(--severity-high-bg); }

    .license-list { display: flex; flex-direction: column; gap: 4px; overflow-y: auto; }
    .license-row {
      border-radius: 4px; overflow: hidden; transition: box-shadow 0.15s;
    }
    .license-row:hover { box-shadow: 0 1px 4px rgba(0,0,0,0.06); }
    .license-row.expanded { border-color: var(--accent); }
    .cat-permissive, .cat-unknown { background: var(--surface); border: 1px solid var(--border); }
    .cat-copyleft { background: var(--severity-critical-bg); border: 1px solid var(--severity-critical); }
    .cat-copyleft-exempted { background: var(--status-success-bg); border: 1px solid var(--status-success); }
    .cat-unapproved { background: var(--severity-high-bg); border: 1px solid var(--severity-high); }
    .lic-header {
      display: flex; align-items: center; gap: 10px; padding: 10px 14px; cursor: pointer;
      transition: background 0.1s;
    }
    .lic-header:hover { background: rgba(0,0,0,0.02); }
    .lic-toggle { font-size: 0.7rem; color: var(--text-muted); width: 14px; flex-shrink: 0; }
    .lic-id { font-weight: 600; font-size: 0.85rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .lic-id-link { color: var(--accent); text-decoration: none; display: inline-flex; align-items: center; gap: 4px; }
    .lic-id-link:hover { text-decoration: underline; }
    .link-icon { font-size: 0.65rem; opacity: 0.6; }
    .lic-cat-badge {
      padding: 2px 7px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.03em; flex-shrink: 0;
    }
    .cat-badge-permissive { background: var(--status-success-bg); color: var(--status-success); }
    .cat-badge-copyleft { background: var(--severity-critical-bg); color: var(--severity-critical); }
    .cat-badge-unapproved { background: var(--severity-high-bg); color: var(--severity-high); }
    .cat-badge-unknown { background: var(--bg); color: var(--text-secondary); }
    .lic-exempted-badge {
      padding: 2px 6px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      background: var(--status-success-bg); color: var(--status-success);
      text-transform: uppercase; letter-spacing: 0.03em; cursor: help; flex-shrink: 0;
    }
    .lic-count { font-size: 0.78rem; color: var(--text-secondary); margin-left: auto; white-space: nowrap; }

    .lic-body { border-top: 1px solid var(--border); padding: 12px 14px 14px; }
    .lic-exemption-note {
      display: flex; align-items: flex-start; gap: 6px;
      font-size: 0.75rem; color: var(--text); line-height: 1.4;
      background: var(--status-success-bg); padding: 8px 12px; border-radius: 3px;
      margin-bottom: 12px;
    }
    .exemption-icon { color: var(--status-success); font-weight: 700; flex-shrink: 0; }
    .lic-url-row {
      display: flex; align-items: center; gap: 8px; margin-bottom: 12px;
      font-size: 0.75rem;
    }
    .lic-url-label { color: var(--text-secondary); font-weight: 500; flex-shrink: 0; }
    .lic-url-link {
      color: var(--accent); text-decoration: none; overflow: hidden;
      text-overflow: ellipsis; white-space: nowrap; font-family: monospace; font-size: 0.72rem;
    }
    .lic-url-link:hover { text-decoration: underline; }

    .lic-pkg-section { margin-bottom: 10px; }
    .lic-pkg-section:last-child { margin-bottom: 0; }
    .lic-pkg-title {
      font-size: 0.7rem; font-weight: 600; text-transform: uppercase;
      letter-spacing: 0.03em; color: var(--text-secondary); margin: 0 0 8px;
    }
    .lic-pkg-title.exempted-title { color: var(--status-success); }
    .lic-pkg-list {
      display: flex; flex-direction: column; gap: 2px;
      max-height: 300px; overflow-y: auto;
    }
    .lic-pkg-item {
      flex-shrink: 0;
      padding: 5px 10px; border-radius: 3px; font-size: 0.75rem;
      background: var(--bg); border: 1px solid var(--border);
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .lic-pkg-item.exempted {
      background: var(--status-success-bg); border-color: var(--status-success);
    }
    .lic-pkg-item app-scope-badge { margin-right: 6px; }
    .lic-pkg-name { color: var(--text); font-family: monospace; font-size: 0.72rem; }
    .lic-pkg-link {
      color: var(--accent); text-decoration: none; font-family: monospace; font-size: 0.72rem;
      display: inline-flex; align-items: center; gap: 4px;
    }
    .lic-pkg-link:hover { text-decoration: underline; }
    .lic-pkg-link.exempted-link { color: var(--status-success); }
    .lic-no-packages { font-size: 0.75rem; color: var(--text-muted); margin: 0; font-style: italic; }
    .dep-table-header {
      display: flex; align-items: center; gap: 16px; padding: 8px 12px;
      background: var(--bg); border-radius: 2px; font-weight: 600; font-size: 0.7rem;
      color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.04em;
      margin-bottom: 2px; border-bottom: 1px solid var(--border);
    }
    .dep-col-name { flex: 1; min-width: 0; }
    .dep-col-scope, .dep-scope { width: 90px; flex-shrink: 0; }
    .dep-col-version { width: 140px; flex-shrink: 0; }
    .dep-col-license { width: 180px; flex-shrink: 0; }
    .dep-row {
      height: 42px; display: flex; align-items: center; gap: 16px;
      padding: 0 12px; border-bottom: 1px solid var(--border); font-size: 0.82rem;
      transition: background 0.1s;
    }
    .dep-row:hover { background: var(--surface-alt); }
    .dep-name {
      font-weight: 500; flex: 1; min-width: 0;
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
      display: flex; align-items: center; gap: 8px;
    }
    .archived-tag {
      background: var(--severity-high); color: #fff;
      padding: 1px 6px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      flex-shrink: 0;
    }
    .dep-version {
      color: var(--text-secondary); width: 140px; flex-shrink: 0;
      font-family: monospace; font-size: 0.78rem;
    }
    .dep-license {
      color: var(--status-success); font-size: 0.75rem;
      width: 180px; flex-shrink: 0; display: flex; align-items: center; gap: 4px;
    }
    .copyleft { color: var(--severity-critical); }
    .exempted { color: var(--status-warning); }
    .dep-exempted-tag {
      font-size: 0.6rem; font-weight: 700; color: var(--status-success);
      background: var(--status-success-bg); padding: 0 3px; border-radius: 2px;
    }
    .vex-content { overflow-y: auto; }
    .crypto-content { overflow-y: auto; gap: 12px; }
    .crypto-pages { display: flex; align-items: center; justify-content: flex-end; gap: 10px; }
    .crypto-error { padding: 12px; color: var(--severity-critical); background: var(--severity-critical-bg); }
    .vex-empty { font-size: 0.8rem; color: var(--text-muted); }
    .vex-empty code { font-size: 0.72rem; background: var(--bg); padding: 1px 5px; border-radius: 2px; }
    .vex-list { display: flex; flex-direction: column; gap: 6px; }
    .vex-row { border: 1px solid var(--border); border-radius: 4px; padding: 10px 14px; background: var(--surface); }
    .vex-row-head { display: flex; align-items: center; gap: 10px; }
    .vex-status-badge {
      padding: 2px 7px; border-radius: 2px; font-size: 0.65rem; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.03em; flex-shrink: 0;
    }
    .vexs-not_affected { background: var(--status-success-bg); color: var(--status-success); }
    .vexs-fixed { background: var(--status-info-bg); color: var(--accent-hover); }
    .vexs-affected { background: var(--severity-critical-bg); color: var(--severity-critical); }
    .vexs-under_investigation { background: var(--bg); color: var(--status-warning); }
    .vex-vuln-id { font-weight: 600; font-size: 0.8rem; color: var(--accent); text-decoration: none; }
    .vex-vuln-id:hover { text-decoration: underline; }
    .vex-origin-badge {
      padding: 1px 6px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      background: var(--bg); color: var(--text-secondary); cursor: help; flex-shrink: 0;
    }
    .vex-ts { margin-left: auto; font-size: 0.7rem; color: var(--text-muted); white-space: nowrap; }
    .vex-row-body { display: flex; gap: 12px; margin-top: 4px; overflow: hidden; }
    .vex-purl { font-family: monospace; font-size: 0.72rem; color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .vex-just { font-size: 0.72rem; color: var(--text); flex-shrink: 0; }
    .vex-row-notes { margin-top: 6px; font-size: 0.75rem; color: var(--text); line-height: 1.4; }
    .vex-row-meta { margin-top: 6px; display: flex; gap: 10px; font-size: 0.7rem; color: var(--text-muted); }
    .vex-tooling { font-family: monospace; }
    .loading { padding: 24px; color: var(--text-muted); }
  `],
})
export class SbomDetailComponent implements OnInit, OnDestroy {
  readonly vulnLabel = primaryVulnId;
  readonly formatSeverityBadge = formatSeverityBadge;
  readonly cvssTooltip = cvssTooltip;
  detail: SBOMDetail | null = null;
  vulns: VulnerabilityListItem[] = [];
  vexStatements: VEXStatementItem[] = [];
  licenses: SBOMLicenseBreakdownItem[] = [];
  flatDeps: FlatDep[] = [];
  activeTab: Tab = 'vulns';
  crypto: CryptoDocument | null = null;
  cryptoError = false;
  cryptoLoading = false;
  cryptoRequestedPage = 1;
  private tabSelected = false;
  private cryptoRequest?: Subscription;
  private readonly destroy$ = new Subject<void>();
  expandedLicense: string | null = null;
  private archivedRepos = new Set<string>();

  constructor(
    private readonly route: ActivatedRoute,
    private readonly api: ApiService,
    private readonly cdr: ChangeDetectorRef,
  ) {}

  ngOnInit(): void {
    const sbomId = this.route.snapshot.paramMap.get('id');
    if (!sbomId) return;

    forkJoin({
      detail: this.api.getSbomDetail(sbomId),
      vulns: this.api.getSbomVulnerabilities(sbomId),
      licenses: this.api.getSbomLicenses(sbomId),
      deps: this.api.getSbomDependencies(sbomId),
      vex: this.api.getSbomVex(sbomId).pipe(catchError(() => of([] as VEXStatementItem[]))),
      archived: this.api.getArchivedPackages(sbomId).pipe(catchError(() => of([] as ArchivedPackageInfo[]))),
    }).pipe(takeUntil(this.destroy$)).subscribe(({ detail, vulns, licenses, deps, vex, archived }) => {
      this.detail = detail;
      this.vulns = vulns;
      this.vexStatements = vex;
      this.licenses = licenses;
      this.buildExemptedSet();
      this.buildArchivedSet(archived || []);
      this.flatDeps = this.flattenTree(deps);
      this.cdr.markForCheck();
    });
    this.loadCrypto(1, true);
  }

  selectTab(tab: Tab): void {
    this.tabSelected = true;
    this.activeTab = tab;
  }

  loadCrypto(page: number, selectDefault = false): void {
    const id = this.route.snapshot.paramMap.get('id');
    if (!id) return;
    this.cryptoRequest?.unsubscribe();
    this.cryptoRequestedPage = page;
    this.cryptoError = false;
    this.cryptoLoading = true;
    this.cryptoRequest = this.api.getDocumentCrypto(id, page).pipe(
      takeUntil(this.destroy$),
      finalize(() => { this.cryptoLoading = false; this.cdr.markForCheck(); }),
    ).subscribe({
      next: crypto => {
        this.crypto = crypto;
        if (selectDefault && crypto.inspected && crypto.total > 0 && !this.tabSelected) this.activeTab = 'crypto';
        this.cdr.markForCheck();
      },
      error: () => { this.cryptoError = true; this.cdr.markForCheck(); },
    });
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  trackByVuln(_i: number, v: VulnerabilityListItem): string { return v.vuln_id + v.purl; }

  reachabilityTooltip(v: VulnerabilityListItem): string {
    if (!v.evidence_source) return v.reachability === 'reachable' ? 'Reachable' : 'Not reachable';
    return `Evidence: ${v.evidence_source}${v.evidence_ref ? ' (' + v.evidence_ref + ')' : ''}`;
  }
  trackByVexStmt(_i: number, s: VEXStatementItem): string { return s.vex_id; }

  /** Heuristic from #334: tooling set, or role mentions automation. */
  isAutomated(s: VEXStatementItem): boolean {
    return !!s.tooling || (s.role || '').toLowerCase().includes('automat');
  }
  trackByDep(_i: number, d: FlatDep): number { return d.index; }
  trackByLicense(_i: number, lic: SBOMLicenseBreakdownItem): string { return lic.license_id; }

  downloadSbom(): void {
    if (!this.detail) return;
    const url = this.api.getSbomDownloadUrl(this.detail.sbom_id);
    const a = document.createElement('a');
    a.href = url;
    a.download = '';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  }

  getNoticeUrl(): string {
    if (!this.detail) return '';
    return this.api.getSbomNoticesUrl(this.detail.sbom_id);
  }

  toggleLicense(licenseId: string): void {
    this.expandedLicense = this.expandedLicense === licenseId ? null : licenseId;
    this.cdr.markForCheck();
  }

  isUrl(value: string): boolean {
    if (!value) return false;
    return value.startsWith('http://') || value.startsWith('https://');
  }

  extractLicenseLabel(url: string): string {
    try {
      const u = new URL(url);
      // Use last meaningful path segment as label
      const segments = u.pathname.split('/').filter(Boolean);
      return segments.length > 0 ? segments[segments.length - 1] : u.hostname;
    } catch {
      return url;
    }
  }

  extractPackageLabel(pkg: string): string {
    if (!this.isUrl(pkg)) return pkg;
    try {
      const u = new URL(pkg);
      // For package URLs, show path without leading slash
      return u.pathname.replace(/^\//, '') || u.hostname;
    } catch {
      return pkg;
    }
  }

  getLicenseCategoryCount(category: string): number {
    return this.licenses
      .filter(l => l.category === category)
      .reduce((sum, l) => sum + l.package_count, 0);
  }

  isCopyleft(license: string): boolean {
    return ['GPL', 'LGPL', 'AGPL', 'MPL', 'EPL', 'EUPL'].some((l) => license.toUpperCase().includes(l));
  }

  isExemptedLicense(license: string): boolean {
    return this.exemptedLicenseIds.has(license);
  }

  isArchivedPurl(purl: string): boolean {
    if (!purl) return false;
    const lower = purl.toLowerCase();
    for (const repo of this.archivedRepos) {
      if (lower.includes(repo)) return true;
    }
    return false;
  }

  getLicenseCardClass(lic: SBOMLicenseBreakdownItem): string {
    if (lic.exempted_packages?.length && (lic.category === 'copyleft' || lic.category === 'unapproved')) {
      return 'cat-copyleft-exempted';
    }
    return 'cat-' + lic.category;
  }

  private buildExemptedSet(): void {
    this.exemptedLicenseIds.clear();
    for (const lic of this.licenses) {
      if (lic.exempted_packages?.length) {
        this.exemptedLicenseIds.add(lic.license_id);
      }
    }
  }

  private buildArchivedSet(archived: ArchivedPackageInfo[]): void {
    this.archivedRepos.clear();
    for (const pkg of archived) {
      if (pkg.repo) {
        this.archivedRepos.add(pkg.repo.toLowerCase());
      }
    }
  }

  private exemptedLicenseIds = new Set<string>();

  packageScope(lic: SBOMLicenseBreakdownItem, pkg: string): DependencyScope {
    return scopeOf(lic.package_scopes, pkg);
  }

  private flattenTree(nodes: DependencyNode[], level = 0): FlatDep[] {
    const result: FlatDep[] = [];
    for (const node of nodes) {
      result.push({
        name: node.name, version: node.version, license: node.license,
        licenseTitle: licenseSourceTooltip(node.license_source),
        purl: node.purl, level, index: node.index,
        scope: node.dependency_scope, depth: node.dependency_depth,
      });
    }
    return result;
  }
}

interface FlatDep {
  name: string;
  version: string;
  license: string;
  licenseTitle: string;
  purl: string;
  level: number;
  index: number;
  scope: DependencyScope;
  depth?: number;
}
