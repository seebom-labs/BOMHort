import { Injectable, signal } from '@angular/core';
import { Observable, Subject } from 'rxjs';
import { ApiService } from './api.service';

export const CLUSTER_STORAGE_KEY = 'bomhort-cluster';

function readStoredCluster(): string {
  try {
    if (typeof localStorage !== 'undefined' && typeof localStorage.getItem === 'function') {
      return localStorage.getItem(CLUSTER_STORAGE_KEY) ?? '';
    }
  } catch {
    // Ignore storage access errors (private browsing, SSR, restricted contexts).
  }
  return '';
}

function writeStoredCluster(cluster: string): void {
  try {
    if (typeof localStorage === 'undefined') {
      return;
    }
    if (cluster) {
      localStorage.setItem(CLUSTER_STORAGE_KEY, cluster);
    } else {
      localStorage.removeItem(CLUSTER_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors.
  }
}

/**
 * Shared cluster filter state across the navbar picker and cluster-aware views.
 *
 * Fetches GET /api/v1/clusters once per app lifetime and persists the active
 * selection in localStorage so switching pages keeps the chosen cluster scope.
 */
@Injectable({ providedIn: 'root' })
export class ClusterService {
  readonly clusters = signal<string[]>([]);
  readonly hasFleet = signal(false);
  readonly showPicker = signal(false);
  readonly selectedCluster = signal<string>(readStoredCluster());

  private readonly changesSubject = new Subject<string>();
  /** Emits whenever selectedCluster changes after initialization. */
  readonly changes$: Observable<string> = this.changesSubject.asObservable();

  private loaded = false;
  private explicitSelection = false;

  constructor(private readonly api: ApiService) {}

  /** Load cluster metadata if it has not been requested yet. */
  ensureLoaded(): void {
    if (!this.loaded) {
      this.load();
    }
  }

  /** Fetch GET /api/v1/clusters and update fleet/picker availability. */
  load(force = false): void {
    if (this.loaded && !force) {
      return;
    }
    this.loaded = true;
    this.api.getClusters().subscribe({
      next: (list) => {
        const items = list ?? [];
        const hasNamed = items.some((c) => c.name !== '');
        const named = items.map((c) => c.name).filter((n) => n !== '');
        const pickerVisible = hasNamed && items.length > 1;

        this.clusters.set(named);
        this.hasFleet.set(hasNamed);
        this.showPicker.set(pickerVisible);

        const current = this.selectedCluster();
        if (current && !this.explicitSelection && (!pickerVisible || !named.includes(current))) {
          this.selectCluster('');
        }
      },
      error: () => {
        this.clusters.set([]);
        this.hasFleet.set(false);
        this.showPicker.set(false);
      },
    });
  }

  /**
   * Resolve initial cluster scope for a view: an explicit URL `?cluster=`
   * parameter wins over localStorage (and becomes the active selection when
   * non-empty); omitting `?cluster=` falls back to the persisted selection.
   */
  resolveCluster(urlCluster: string | null): string {
    if (urlCluster !== null) {
      const trimmed = urlCluster.trim();
      if (trimmed) {
        this.applySelection(trimmed, false);
      }
      return trimmed;
    }
    return this.selectedCluster();
  }

  /** Set active cluster (empty string resets to "All clusters"). */
  selectCluster(cluster: string): void {
    this.applySelection(cluster.trim(), true);
  }

  private applySelection(next: string, notify: boolean): void {
    this.explicitSelection = true;
    writeStoredCluster(next);
    if (next === this.selectedCluster()) {
      return;
    }
    this.selectedCluster.set(next);
    if (notify) {
      this.changesSubject.next(next);
    }
  }
}
