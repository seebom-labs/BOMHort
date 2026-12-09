package osvsnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestManifestValidate(t *testing.T) {
	cases := []struct {
		name  string
		files []File
		ok    bool
	}{
		{"sync names", []File{{Ecosystem: "npm", Name: "npm.zip"}, {Ecosystem: "Rocky Linux", Name: "Rocky_Linux.zip"}}, true},
		{"global export", []File{{Ecosystem: GlobalExport, Name: "all.zip"}}, true},
		{"no files", nil, true},
		{"path traversal", []File{{Ecosystem: "npm", Name: "../../../../planted.txt"}}, false},
		{"absolute path", []File{{Ecosystem: "npm", Name: "/etc/planted.zip"}}, false},
		{"name of another ecosystem", []File{{Ecosystem: "npm", Name: "Debian.zip"}}, false},
		{"no ecosystem", []File{{Ecosystem: "", Name: ".zip"}}, false},
		{"listed twice", []File{{Ecosystem: "npm", Name: "npm.zip"}, {Ecosystem: "npm", Name: "npm.zip"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Manifest{ID: "0123456789abcdef0123", Files: c.files}.validate()
			if (err == nil) != c.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// A manifest in the bucket that names a file outside the snapshot must be
// rejected before anything is downloaded (review of #649).
func TestPullRejectsUnsafeFileNames(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	refresher := t.TempDir()
	res := mustSync(t, srv.options(refresher, "npm"))
	store := newMemStore()
	loc := newLocation(store, "fleet", "osv/")
	if err := Publish(context.Background(), refresher, loc); err != nil {
		t.Fatal(err)
	}

	const planted = "../../../../planted.txt"
	payload := []byte("planted")
	manifestKey := "fleet/" + loc.key(snapshotsDir, res.Manifest.ID, manifestFile)
	var m Manifest
	if err := json.Unmarshal(store.objects[manifestKey], &m); err != nil {
		t.Fatal(err)
	}
	m.Files[0].Name, m.Files[0].Size = planted, int64(len(payload))
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	store.objects[manifestKey] = data
	for _, n := range []string{planted, planted + indexSuffix} {
		store.objects["fleet/"+loc.key(snapshotsDir, res.Manifest.ID, n)] = payload
	}

	root := t.TempDir()
	worker := filepath.Join(root, "a", "b", "c", "osv")
	if _, err := Pull(context.Background(), worker, loc); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Pull of a manifest naming %q = %v, want ErrUnavailable", planted, err)
	}
	if id, _ := readCurrent(worker); id != "" {
		t.Fatalf("snapshot with an unsafe file name activated: %s", id)
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "planted.txt" {
			t.Errorf("Pull wrote %s", p)
		}
		return nil
	})
}

// The local manifest is checked too: Open must not join an unsafe name.
func TestOpenRejectsUnsafeFileNames(t *testing.T) {
	srv := newExportServer(t)
	srv.set("npm/all.zip", exportZip(t, npmRecord("GHSA-1", "4.17.21")), "")
	dir := t.TempDir()
	res := mustSync(t, srv.options(dir, "npm"))

	m := res.Manifest
	m.Files = append([]File(nil), m.Files...)
	m.Files[0].Name = "../npm.zip"
	if err := writeJSONAtomic(filepath.Join(snapshotPath(dir, m.ID), manifestFile), m); err != nil {
		t.Fatal(err)
	}
	if _, err := readManifest(dir, m.ID); err == nil {
		t.Fatal("readManifest accepted an unsafe file name")
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open with an unsafe file name = %v, want ErrUnavailable", err)
	}
}
