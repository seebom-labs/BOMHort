package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoad_OSVDefaults(t *testing.T) {
	for _, k := range []string{"OSV_MODE", "OSV_SNAPSHOT_DIR", "OSV_SNAPSHOT_SOURCE", "OSV_SNAPSHOT_ECOSYSTEMS", "OSV_SNAPSHOT_MAX_AGE", "OSV_SNAPSHOT_S3_BUCKET"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OSVMode != OSVModeRemote || cfg.LocalOSV() {
		t.Errorf("default OSV mode = %q, want remote", cfg.OSVMode)
	}
	if cfg.OSVSnapshotSource != "https://osv-vulnerabilities.storage.googleapis.com" || cfg.OSVSnapshotMaxAge != 48*time.Hour {
		t.Errorf("defaults: source %q, max age %s", cfg.OSVSnapshotSource, cfg.OSVSnapshotMaxAge)
	}
	if cfg.OSVSnapshotS3Prefix != "_bomhort/osv-snapshots/" || len(cfg.OSVSnapshotEcosystems) != 0 {
		t.Errorf("defaults: prefix %q, ecosystems %v", cfg.OSVSnapshotS3Prefix, cfg.OSVSnapshotEcosystems)
	}
}

func TestLoad_OSVLocal(t *testing.T) {
	t.Setenv("OSV_MODE", " LOCAL ")
	t.Setenv("OSV_SNAPSHOT_DIR", "/data/osv")
	t.Setenv("OSV_SNAPSHOT_SOURCE", "file:///mirror/osv")
	t.Setenv("OSV_SNAPSHOT_ECOSYSTEMS", "Debian, npm,Rocky Linux")
	t.Setenv("OSV_SNAPSHOT_MAX_AGE", "72h")
	t.Setenv("S3_BUCKETS", `[{"name":"fleet"}]`)
	t.Setenv("OSV_SNAPSHOT_S3_BUCKET", "fleet")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LocalOSV() || cfg.OSVSnapshotMaxAge != 72*time.Hour {
		t.Errorf("mode %q, max age %s", cfg.OSVMode, cfg.OSVSnapshotMaxAge)
	}
	if want := []string{"Debian", "npm", "Rocky Linux"}; !reflect.DeepEqual(cfg.OSVSnapshotEcosystems, want) {
		t.Errorf("ecosystems = %v, want %v", cfg.OSVSnapshotEcosystems, want)
	}
}

func TestLoad_OSVInvalid(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"unknown mode", map[string]string{"OSV_MODE": "mirror"}, "OSV_MODE"},
		{"bad max age", map[string]string{"OSV_SNAPSHOT_MAX_AGE": "two days"}, "OSV_SNAPSHOT_MAX_AGE"},
		{"zero max age", map[string]string{"OSV_SNAPSHOT_MAX_AGE": "0s"}, "OSV_SNAPSHOT_MAX_AGE"},
		{"http source", map[string]string{"OSV_MODE": "local", "OSV_SNAPSHOT_SOURCE": "http://mirror.example"}, "OSV_SNAPSHOT_SOURCE"},
		{"empty dir", map[string]string{"OSV_MODE": "local", "OSV_SNAPSHOT_DIR": " "}, "OSV_SNAPSHOT_DIR"},
		{"unknown bucket", map[string]string{"OSV_MODE": "local", "OSV_SNAPSHOT_S3_BUCKET": "elsewhere"}, "OSV_SNAPSHOT_S3_BUCKET"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("S3_BUCKETS", "")
			t.Setenv("S3_BUCKET", "")
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Load() error = %v, want it to name %s", err, c.want)
			}
		})
	}
}
