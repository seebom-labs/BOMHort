package cryptolibrary

import "testing"

func TestBouncyCastleThreshold(t *testing.T) {
	catalog, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range []string{"bcprov-jdk18on", "bcprov-jdk15to18"} {
		for _, tc := range []struct{ version, status string }{
			{"1.78", "unknown"},
			{"1.79", "catalogued_capability"},
			{"1.80", "catalogued_capability"},
			{"1.80-SNAPSHOT", "unknown"},
		} {
			got, found := catalog.Match("pkg:maven/org.bouncycastle/"+artifact+"@"+tc.version, tc.version)
			if !found || got.PQCCapability != tc.status {
				t.Errorf("%s %s: %+v, found %v", artifact, tc.version, got, found)
			}
		}
	}
}
