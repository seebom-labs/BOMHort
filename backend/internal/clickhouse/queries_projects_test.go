package clickhouse

import (
	"reflect"
	"testing"
)

func TestProjectRowFilters(t *testing.T) {
	tests := []struct {
		name      string
		tag       string
		origin    string
		cluster   string
		wantWhere string
		wantArgs  []any
	}{
		{
			name:      "empty",
			wantWhere: "",
			wantArgs:  nil,
		},
		{
			name:      "cluster only",
			cluster:   "prod-eu",
			wantWhere: "WHERE s.cluster = ?",
			wantArgs:  []any{"prod-eu"},
		},
		{
			name:      "all filters preserve arg order",
			tag:       "sandbox",
			origin:    "ci",
			cluster:   "prod-eu",
			wantWhere: "WHERE has(s.tags, ?) AND s.origin = ? AND s.cluster = ?",
			wantArgs:  []any{"sandbox", "ci", "prod-eu"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			where, args := projectRowFilters(tc.tag, tc.origin, tc.cluster)
			if where != tc.wantWhere {
				t.Errorf("where = %q, want %q", where, tc.wantWhere)
			}
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Errorf("args = %#v, want %#v", args, tc.wantArgs)
			}
		})
	}
}

func TestAppendOriginClusterFilter(t *testing.T) {
	names := []string{"api", "web"}
	tests := []struct {
		name       string
		origin     string
		cluster    string
		wantFilter string
		wantArgs   []any
	}{
		{
			name:       "none",
			wantFilter: "s.project_name IN (?)",
			wantArgs:   []any{names},
		},
		{
			name:       "cluster only",
			cluster:    "prod-us",
			wantFilter: "s.project_name IN (?) AND s.cluster = ?",
			wantArgs:   []any{names, "prod-us"},
		},
		{
			name:       "origin and cluster",
			origin:     "cluster-scan",
			cluster:    "prod-us",
			wantFilter: "s.project_name IN (?) AND s.origin = ? AND s.cluster = ?",
			wantArgs:   []any{names, "cluster-scan", "prod-us"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			filter, args := appendOriginClusterFilter(names, tc.origin, tc.cluster)
			if filter != tc.wantFilter {
				t.Errorf("filter = %q, want %q", filter, tc.wantFilter)
			}
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Errorf("args = %#v, want %#v", args, tc.wantArgs)
			}
		})
	}
}
