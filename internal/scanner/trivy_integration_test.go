//go:build integration

package scanner

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Fixture: an Alpine 3.18 image whose apk database lists libcrypto3 3.1.0-r4,
// which is affected by CVE-2023-2650 (fixed in 3.1.1-r0). Only the metadata
// trivy reads is present, so the image is a few hundred bytes.
const (
	fixtureCVE     = "CVE-2023-2650"
	fixturePkg     = "libcrypto3"
	fixtureVersion = "3.1.0-r4"
	fixtureFixedIn = "3.1.1-r0"
)

const fixtureApkDB = "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
	"P:" + fixturePkg + "\n" +
	"V:" + fixtureVersion + "\n" +
	"A:x86_64\n" +
	"o:openssl\n" +
	"L:Apache-2.0\n\n"

func fixtureLayer(t *testing.T) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct{ name, body string }{
		{"etc/alpine-release", "3.18.0\n"},
		{"etc/os-release", "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.18.0\n"},
		{"lib/apk/db/installed", fixtureApkDB},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

// pushFixture serves an in-memory OCI registry and pushes the fixture image to
// it, returning the image reference and digest.
func pushFixture(t *testing.T) (ref, digest string) {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)

	// The config must be set before the layer so the diff IDs are recorded.
	base, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: "linux", Architecture: runtime.GOARCH})
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(base, fixtureLayer(t))
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	tag, err := name.NewTag(host+"/fixture/alpine-openssl:1", name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img); err != nil {
		t.Fatalf("push fixture: %v", err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return tag.String(), d.String()
}

func TestTrivyScanLocalRegistryKnownCVE(t *testing.T) {
	cache := os.Getenv("TRIVY_CACHE_DIR")
	if cache == "" {
		cache = t.TempDir()
	}
	s := NewTrivyScanner()
	s.CacheDir = cache
	s.Insecure = true // the local registry speaks plain HTTP

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	// The vulnerability DB download is the only network dependency.
	if err := s.EnsureDB(ctx); err != nil {
		t.Fatalf("EnsureDB: %v", err)
	}

	ref, digest := pushFixture(t)
	rep, err := s.Scan(ctx, Request{ImageRef: ref, ImageDigest: digest, Timeout: 5 * time.Minute})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.VulnDBVersion == "" {
		t.Error("report has no vulnerability DB version")
	}
	for _, f := range rep.Findings {
		if f.VulnID != fixtureCVE {
			continue
		}
		if f.PackageName != fixturePkg || f.Version != fixtureVersion {
			t.Errorf("finding = %s %s, want %s %s", f.PackageName, f.Version, fixturePkg, fixtureVersion)
		}
		if f.FixedIn != fixtureFixedIn {
			t.Errorf("FixedIn = %q, want %q", f.FixedIn, fixtureFixedIn)
		}
		if f.Severity == SeverityUnknown {
			t.Errorf("severity is UNKNOWN, want a real severity")
		}
		return
	}
	t.Fatalf("expected %s in findings, got %d findings: %+v", fixtureCVE, len(rep.Findings), rep.Findings)
}
