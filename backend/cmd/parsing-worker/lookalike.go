package main

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clearlydefined"
	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
	"github.com/seebom-labs/bomhort/backend/pkg/models"
)

type lookalikePersister interface {
	InsertLookalikeCache(ctx context.Context, entries map[string][]string) error
}

var lookalikeWG sync.WaitGroup

// WaitLookalikes blocks until in-flight background lookalike lookups complete.
func WaitLookalikes() {
	lookalikeWG.Wait()
}

// resolveSBOMLookalikes populates LookalikeOf from the preloaded deps.dev cache
// on the ingest path and queues uncached packages for background resolution (#531).
func resolveSBOMLookalikes(ctx context.Context, store lookalikePersister, skipDepsDev bool, ddResolver *depsdev.Resolver, pkgs *models.SBOMPackages, privatePrefixes []string) {
	if pkgs == nil {
		return
	}
	lookalikes := make([]string, len(pkgs.PackageNames))
	if ddResolver == nil || skipDepsDev {
		pkgs.LookalikeOf = lookalikes
		return
	}

	var uncached []depsdev.PackageVersion
	seenUncached := make(map[string]bool)

	for i, purl := range pkgs.PackagePURLs {
		if purl == "" || isFirstPartyPURL(purl) || clearlydefined.IsPrivatePackage(purl, privatePrefixes) {
			continue
		}
		pv, ok := depsdev.ExtractPackage(purl)
		if !ok {
			continue
		}
		if cached, hit := ddResolver.CachedSimilarlyNamedPackages(pv.System, pv.Name); hit {
			if len(cached) > 0 {
				lookalikes[i] = strings.Join(cached, ", ")
			}
			continue
		}
		cacheKey := pv.System + ":" + pv.Name
		if !seenUncached[cacheKey] {
			seenUncached[cacheKey] = true
			uncached = append(uncached, pv)
		}
	}

	pkgs.LookalikeOf = lookalikes
	if len(uncached) == 0 {
		return
	}

	lookalikeWG.Add(1)
	go func(toFetch []depsdev.PackageVersion) {
		defer lookalikeWG.Done()
		bgCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()

		for _, pv := range toFetch {
			if bgCtx.Err() != nil {
				break
			}
			ddResolver.SimilarlyNamedPackages(bgCtx, pv.System, pv.Name)
		}
		if store != nil {
			if entries := ddResolver.LookalikeCacheEntries(); len(entries) > 0 {
				persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				defer persistCancel()
				_ = store.InsertLookalikeCache(persistCtx, entries)
			}
		}
	}(uncached)
}
