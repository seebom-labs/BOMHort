package clickhouse

import (
	"reflect"
	"testing"
)

func TestParallelStringsPadsAndTrimsToPackageCount(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		n      int
		fill   string
		want   []string
	}{
		{"nil column is filled", nil, 2, "unchecked", []string{"unchecked", "unchecked"}},
		{"short column is padded", []string{"verified"}, 3, "unchecked", []string{"verified", "unchecked", "unchecked"}},
		{"long column is trimmed", []string{"a", "b", "c"}, 2, "", []string{"a", "b"}},
		{"exact column is kept", []string{"sha1:aa", ""}, 2, "", []string{"sha1:aa", ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parallelStrings(tt.values, tt.n, tt.fill); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parallelStrings(%v, %d, %q) = %v, want %v", tt.values, tt.n, tt.fill, got, tt.want)
			}
		})
	}
}
