package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"

	trivydbpkg "github.com/aquasecurity/trivy-db/pkg/db"
	trivydbmeta "github.com/aquasecurity/trivy-db/pkg/metadata"
	"github.com/aquasecurity/trivy/pkg/commands/operation"
	trivydb "github.com/aquasecurity/trivy/pkg/db"
	fanaltypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// EnsureDB makes the vulnerability DB usable before the first scan: it
// downloads it, or in offline mode only verifies the pre-populated cache.
// It serializes with scans because trivy keeps process-global DB state.
func (t *TrivyScanner) EnsureDB(ctx context.Context) error {
	dbRepos, err := parseRefs(t.DBRepository, trivydb.DefaultGCRRepository, trivydb.DefaultGHCRRepository)
	if err != nil {
		return fmt.Errorf("parse DB repository: %w", err)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if err := operation.DownloadDB(ctx, t.Version(), cacheDirOrDefault(t.CacheDir), dbRepos, true, t.Offline,
		fanaltypes.RegistryOptions{Insecure: t.Insecure}); err != nil {
		return fmt.Errorf("vulnerability DB: %w", err)
	}
	return t.DBReady()
}

// DBReady reports whether a vulnerability DB that this build can read is in
// the cache. It reads files only, so it is safe to call while a scan runs.
func (t *TrivyScanner) DBReady() error {
	dir := trivydb.Dir(cacheDirOrDefault(t.CacheDir))
	if _, err := os.Stat(trivydbpkg.Path(dir)); err != nil {
		return fmt.Errorf("vulnerability DB file: %w", err)
	}
	meta, err := trivydbmeta.NewClient(dir).Get()
	if err != nil {
		return fmt.Errorf("vulnerability DB metadata: %w", err)
	}
	if meta.Version != trivydbpkg.SchemaVersion {
		return fmt.Errorf("vulnerability DB schema %d, want %d", meta.Version, trivydbpkg.SchemaVersion)
	}
	return nil
}

var errNoDB = errors.New("vulnerability DB not ready")
