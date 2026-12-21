package scanner

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	trivydbpkg "github.com/aquasecurity/trivy-db/pkg/db"
	trivydb "github.com/aquasecurity/trivy/pkg/db"
)

func writeDB(t *testing.T, cache string, version int, withFile bool) {
	t.Helper()
	dir := trivydb.Dir(cache)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if withFile {
		if err := os.WriteFile(trivydbpkg.Path(dir), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	meta := `{"Version":` + strconv.Itoa(version) + `}`
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDBReady(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(cache string)
		wantErr bool
	}{
		{"empty cache", func(string) {}, true},
		{"metadata without db file", func(c string) { writeDB(t, c, trivydbpkg.SchemaVersion, false) }, true},
		{"old schema", func(c string) { writeDB(t, c, trivydbpkg.SchemaVersion-1, true) }, true},
		{"usable", func(c string) { writeDB(t, c, trivydbpkg.SchemaVersion, true) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrivyScanner()
			s.CacheDir = t.TempDir()
			tc.setup(s.CacheDir)
			if err := s.DBReady(); (err != nil) != tc.wantErr {
				t.Fatalf("DBReady() = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestEnsureDBOfflineWithoutCacheFails(t *testing.T) {
	s := NewTrivyScanner()
	s.CacheDir = t.TempDir()
	s.Offline = true
	if err := s.EnsureDB(t.Context()); err == nil {
		t.Fatal("offline EnsureDB with an empty cache must fail, not report ready")
	}
}

func TestEnsureDBOfflineWithCache(t *testing.T) {
	s := NewTrivyScanner()
	s.CacheDir = t.TempDir()
	s.Offline = true
	writeDB(t, s.CacheDir, trivydbpkg.SchemaVersion, true)
	if err := s.EnsureDB(t.Context()); err != nil {
		t.Fatalf("EnsureDB: %v", err)
	}
}
