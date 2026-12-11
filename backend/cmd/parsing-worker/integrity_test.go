package main

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/config"
)

type fakeHashChecker struct {
	prefix   string
	hashes   map[string][]string
	definite bool
	asked    []string
}

func (f *fakeHashChecker) RegistryHashes(_ context.Context, purl string) ([]string, bool, bool) {
	if !strings.HasPrefix(purl, f.prefix) {
		return nil, false, false
	}
	f.asked = append(f.asked, purl)
	return f.hashes[purl], true, f.definite
}

func TestCheckPackageIntegrity(t *testing.T) {
	npm := &fakeHashChecker{prefix: "pkg:npm/", definite: true, hashes: map[string][]string{
		"pkg:npm/good@1.0.0": {"sha1:aa"},
		"pkg:npm/bad@1.0.0":  {"sha1:ff"},
	}}
	flaky := &fakeHashChecker{prefix: "pkg:pypi/", definite: false}

	purls := []string{
		"pkg:npm/app@1.0.0",          // root: the product itself
		"pkg:npm/good@1.0.0",         // verified
		"pkg:npm/bad@1.0.0",          // mismatch
		"pkg:npm/nohash@1.0.0",       // SBOM states no hash
		"pkg:golang/x/y@v1.0.0",      // no checker for the ecosystem
		"pkg:pypi/requests@2.0",      // registry gave no definite answer
		"pkg:npm/@acme/secret@1.0.0", // private prefix
		"",                           // no purl
	}
	hashes := []string{"sha1:00", "sha1:aa", "sha1:aa", "", "sha256:11", "sha256:22", "sha1:33", "sha1:44"}

	got := checkPackageIntegrity(context.Background(), []hashChecker{npm, flaky}, purls, hashes, []uint32{0}, []string{"pkg:npm/@acme/"})

	want := []string{"unchecked", "verified", "mismatch", "unverifiable", "unchecked", "unchecked", "unchecked", "unchecked"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("integrity =\n %v\nwant\n %v", got, want)
	}
	for _, p := range npm.asked {
		if p == "pkg:npm/app@1.0.0" || p == "pkg:npm/@acme/secret@1.0.0" || p == "pkg:npm/nohash@1.0.0" {
			t.Errorf("registry must not be asked about %s", p)
		}
	}
}

func TestCheckPackageIntegrity_NoCheckersLeavesAllUnchecked(t *testing.T) {
	got := checkPackageIntegrity(context.Background(), nil, []string{"pkg:npm/a@1"}, []string{"sha1:aa"}, nil, nil)
	if !reflect.DeepEqual(got, []string{"unchecked"}) {
		t.Errorf("got %v, want [unchecked]", got)
	}
}

func TestHashCheckersFromResolvers(t *testing.T) {
	got := hashCheckersFrom(buildRegistryResolvers(&config.Config{}, nil))
	if len(got) != 2 {
		t.Errorf("got %d hash checkers, want 2 (npm, pypi)", len(got))
	}
}

func TestCheckPackageIntegrity_ShortHashColumnReadsAsNoHash(t *testing.T) {
	npm := &fakeHashChecker{prefix: "pkg:npm/", definite: true}
	got := checkPackageIntegrity(context.Background(), []hashChecker{npm}, []string{"pkg:npm/a@1"}, nil, nil, nil)
	if !reflect.DeepEqual(got, []string{"unverifiable"}) {
		t.Errorf("got %v, want [unverifiable]", got)
	}
}

func TestCountStatus(t *testing.T) {
	if n := countStatus([]string{"mismatch", "verified", "mismatch"}, "mismatch"); n != 2 {
		t.Errorf("countStatus = %d, want 2", n)
	}
}
