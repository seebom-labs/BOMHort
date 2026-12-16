package clickhouse

import (
	"strings"
	"testing"
)

// Version skew names a row without a project by its source_file, so the
// ?project= filter has to accept that name as well as the derived key (#862).
func TestSBOMProjectCondition(t *testing.T) {
	for _, want := range []string{
		"(" + projectKeyExpr + ") = ?",
		"s.project = '' AND s.source_file = ?",
	} {
		if !strings.Contains(sbomProjectCondition, want) {
			t.Errorf("sbomProjectCondition is missing %q", want)
		}
	}
	if got := strings.Count(sbomProjectCondition, "?"); got != 2 {
		t.Errorf("placeholders = %d, want 2", got)
	}
}
