package clickhouse

import (
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/cryptolibrary"
)

func TestCryptoLibraryAssessmentKeepsUnparseablePURLsAsUnknown(t *testing.T) {
	catalog, err := cryptolibrary.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, purl := range []string{
		"pkg:conan/openssl@3.0.8@_/_",
		"PKG:npm/crypto-js@4.2.0",
	} {
		assessment := cryptoLibraryAssessment(catalog, purl, "")
		if assessment.PQCCapability == "" {
			t.Errorf("%q has no assessment", purl)
		}
		if _, ok := catalog.Match(purl, ""); !ok &&
			(assessment.PQCCapability != "unknown" || assessment.Reason == "") {
			t.Errorf("%q was not retained as an explicit unknown: %+v", purl, assessment)
		}
	}
}
