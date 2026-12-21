import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CLUSTER_STORAGE_KEY, ClusterService } from './cluster.service';
import { ClusterListItem } from './api.models';

function clusterRow(name: string): ClusterListItem {
  return {
    name,
    sbom_count: 1,
    package_count: 10,
    vuln_count: 1,
    last_ingested: '2026-06-01T00:00:00Z',
  };
}

function installMemoryStorage(): void {
  if (typeof localStorage !== 'undefined' && typeof localStorage.removeItem === 'function') {
    return;
  }
  const store = new Map<string, string>();
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    writable: true,
    value: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => { store.set(key, String(value)); },
      removeItem: (key: string) => { store.delete(key); },
      clear: () => { store.clear(); },
    },
  });
}

describe('ClusterService', () => {
  let service: ClusterService;
  let httpMock: HttpTestingController;

  beforeEach(() => {
    installMemoryStorage();
    localStorage.removeItem(CLUSTER_STORAGE_KEY);
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    service = TestBed.inject(ClusterService);
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpMock.verify();
    if (typeof localStorage !== 'undefined' && typeof localStorage.removeItem === 'function') {
      localStorage.removeItem(CLUSTER_STORAGE_KEY);
    }
  });

  it('hides fleet and picker when API returns no clusters or only the unclustered bucket', () => {
    service.load();
    httpMock.expectOne('/api/v1/clusters').flush([clusterRow('')]);
    expect(service.hasFleet()).toBe(false);
    expect(service.showPicker()).toBe(false);
    expect(service.clusters()).toEqual([]);

    service.load(true);
    httpMock.expectOne('/api/v1/clusters').flush([]);
    expect(service.hasFleet()).toBe(false);
    expect(service.showPicker()).toBe(false);
  });

  it('shows fleet but hides picker when API returns a single named cluster', () => {
    service.load();
    httpMock.expectOne('/api/v1/clusters').flush([clusterRow('prod-eu')]);
    expect(service.hasFleet()).toBe(true);
    expect(service.showPicker()).toBe(false);
    expect(service.clusters()).toEqual(['prod-eu']);
  });

  it('shows picker when two or more cluster buckets exist (including mixed fleet + unclustered)', () => {
    service.load();
    httpMock.expectOne('/api/v1/clusters').flush([clusterRow('prod-eu'), clusterRow('')]);
    expect(service.hasFleet()).toBe(true);
    expect(service.showPicker()).toBe(true);
    expect(service.clusters()).toEqual(['prod-eu']);
  });

  it('persists selected cluster in localStorage and removes key on All clusters', () => {
    const seen: string[] = [];
    service.changes$.subscribe((v) => seen.push(v));

    service.selectCluster('prod-eu');
    expect(service.selectedCluster()).toBe('prod-eu');
    expect(localStorage.getItem(CLUSTER_STORAGE_KEY)).toBe('prod-eu');

    // Selecting the same value does not emit duplicate change events.
    service.selectCluster('prod-eu');

    service.selectCluster('');
    expect(service.selectedCluster()).toBe('');
    expect(localStorage.getItem(CLUSTER_STORAGE_KEY)).toBeNull();
    expect(seen).toEqual(['prod-eu', '']);
  });

  it('clears stale localStorage cluster if no longer returned by API', () => {
    localStorage.setItem(CLUSTER_STORAGE_KEY, 'retired-cluster');
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    const freshService = TestBed.inject(ClusterService);
    const freshHttp = TestBed.inject(HttpTestingController);

    expect(freshService.selectedCluster()).toBe('retired-cluster');
    freshService.load();
    freshHttp.expectOne('/api/v1/clusters').flush([clusterRow('prod-eu'), clusterRow('prod-us')]);

    expect(freshService.selectedCluster()).toBe('');
    expect(localStorage.getItem(CLUSTER_STORAGE_KEY)).toBeNull();
    freshHttp.verify();
  });

  it('prefers explicit ?cluster= query param over stored selection', () => {
    service.selectCluster('prod-eu');
    expect(service.resolveCluster('prod-us')).toBe('prod-us');
    expect(service.selectedCluster()).toBe('prod-us');
    expect(service.resolveCluster(null)).toBe('prod-us');
    expect(service.resolveCluster('')).toBe('');
    // Explicit empty string from URL overrides without clobbering user storage.
    expect(service.selectedCluster()).toBe('prod-us');
  });

  it('ensureLoaded fetches clusters at most once and handles API errors gracefully', () => {
    service.ensureLoaded();
    service.ensureLoaded();
    httpMock.expectOne('/api/v1/clusters').error(new ProgressEvent('network'));

    expect(service.hasFleet()).toBe(false);
    expect(service.showPicker()).toBe(false);
    expect(service.clusters()).toEqual([]);
  });
});
