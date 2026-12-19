package evidence

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Hit is a pattern found at a location.
type Hit struct {
	Pattern string
	Where   string
}

// ImageResult is what an image's filesystem shows for one rule.
type ImageResult struct {
	Hits        []Hit    // rule patterns found
	UnknownHits []Hit    // unknown patterns found
	Gaps        []string // content that could not be inspected
	Files       int      // regular files searched
	Entries     int      // archive entries searched
}

// ImageSource inspects an image's filesystem for a rule.
type ImageSource interface {
	Inspect(ctx context.Context, imageRef, digest string, auth authn.Authenticator, rule *Rule) (ImageResult, error)
}

// Limits on what is searched, so a hostile or huge image cannot exhaust the
// node. Content beyond a limit is reported as a gap (verdict Unknown).
const (
	maxArchiveBytes   = 1 << 30   // one .jar/.war/.ear, compressed
	maxNestedBytes    = 256 << 20 // one archive inside an archive, uncompressed
	maxArchiveDepth   = 3
	inMemoryThreshold = 16 << 20 // spool larger archives to a temp file
)

// maxScannedBytes bounds everything read for one image, uncompressed. A
// variable so tests can lower it.
var maxScannedBytes int64 = 8 << 30

// RegistryImageSource pulls the image from its registry and walks the
// flattened filesystem (whiteouts applied), searching every regular file and
// every entry of Java archives, including nested ones.
type RegistryImageSource struct {
	// Platform selects the image of a multi-arch index; it should match the
	// scanner's.
	Platform v1.Platform
	// TempDir holds large archives while they are searched. Empty means the
	// OS default.
	TempDir string
}

// Inspect implements ImageSource.
func (s *RegistryImageSource) Inspect(ctx context.Context, imageRef, digest string, auth authn.Authenticator, rule *Rule) (ImageResult, error) {
	ref, err := name.ParseReference(imageRef, name.WeakValidation)
	if err != nil {
		return ImageResult{}, fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}
	pinned, err := name.NewDigest(ref.Context().Name()+"@"+digest, name.WeakValidation)
	if err != nil {
		return ImageResult{}, fmt.Errorf("pin %q to %q: %w", imageRef, digest, err)
	}
	if auth == nil {
		auth = authn.Anonymous
	}
	img, err := remote.Image(pinned, remote.WithContext(ctx), remote.WithAuth(auth), remote.WithPlatform(s.Platform))
	if err != nil {
		return ImageResult{}, fmt.Errorf("fetch image: %w", err)
	}
	return s.inspectImage(ctx, img, rule)
}

func (s *RegistryImageSource) inspectImage(ctx context.Context, img v1.Image, rule *Rule) (ImageResult, error) {
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	w := &walker{
		ctx:     ctx,
		rule:    rule,
		match:   newMatcher(rule.Patterns, rule.UnknownPatterns),
		tempDir: s.TempDir,
	}
	tr := tar.NewReader(fs)
	for {
		if err := ctx.Err(); err != nil {
			return ImageResult{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ImageResult{}, fmt.Errorf("read image filesystem: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		p := "/" + strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if err := w.file(tr, hdr.Size, p); err != nil {
			return ImageResult{}, err
		}
	}
	return w.res, nil
}

type walker struct {
	ctx     context.Context
	rule    *Rule
	match   *matcher
	tempDir string
	scanned int64
	res     ImageResult
}

func isArchive(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".jar", ".war", ".ear":
		return true
	}
	return false
}

// file searches one regular file of the image filesystem.
func (w *walker) file(r io.Reader, size int64, p string) error {
	if w.rule.excluded(p) {
		return nil
	}
	if isArchive(p) {
		if size > maxArchiveBytes {
			w.gap("%s: archive larger than %d MiB not searched", p, maxArchiveBytes>>20)
			return nil
		}
		ra, cleanup, err := w.spool(r, size)
		if err != nil {
			return err
		}
		defer cleanup()
		w.archive(ra, size, p, 1)
		return nil
	}
	w.res.Files++
	return w.search(r, p)
}

// search runs the matcher over r, recording hits at where.
func (w *walker) search(r io.Reader, where string) error {
	if w.scanned > maxScannedBytes {
		w.gap("%s: not searched, image larger than the %d MiB search budget", where, maxScannedBytes>>20)
		return nil
	}
	// Bound each read by the remaining budget, so a single compressed entry
	// (a zip bomb) cannot expand without limit.
	remaining := maxScannedBytes - w.scanned
	found, n, err := w.match.scan(io.LimitReader(r, remaining+1))
	w.scanned += n
	if err != nil {
		return fmt.Errorf("read %s: %w", where, err)
	}
	if n > remaining {
		w.gap("%s: not fully searched, image larger than the %d MiB search budget", where, maxScannedBytes>>20)
	}
	hits, unknown := w.rule.classify(found, where)
	w.res.Hits = append(w.res.Hits, hits...)
	w.res.UnknownHits = append(w.res.UnknownHits, unknown...)
	return nil
}

// archive searches the entries of a zip-format Java archive.
func (w *walker) archive(ra io.ReaderAt, size int64, where string, depth int) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		w.gap("%s: unreadable archive (%v)", where, err)
		return
	}
	for _, f := range zr.File {
		if w.ctx.Err() != nil {
			return
		}
		if f.FileInfo().IsDir() || w.rule.excluded(f.Name) {
			continue
		}
		entry := where + "!/" + f.Name
		if isArchive(f.Name) {
			if depth >= maxArchiveDepth {
				w.gap("%s: archive nested deeper than %d levels not searched", entry, maxArchiveDepth)
				continue
			}
			if f.UncompressedSize64 > maxNestedBytes {
				w.gap("%s: nested archive larger than %d MiB not searched", entry, maxNestedBytes>>20)
				continue
			}
			w.nested(f, entry, depth)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			w.gap("%s: unreadable entry (%v)", entry, err)
			continue
		}
		w.res.Entries++
		if err := w.search(rc, entry); err != nil {
			w.gap("%s: %v", entry, err)
		}
		_ = rc.Close()
	}
}

func (w *walker) nested(f *zip.File, entry string, depth int) {
	rc, err := f.Open()
	if err != nil {
		w.gap("%s: unreadable entry (%v)", entry, err)
		return
	}
	defer func() { _ = rc.Close() }()
	size := int64(f.UncompressedSize64)
	ra, cleanup, err := w.spool(io.LimitReader(rc, size), size)
	if err != nil {
		w.gap("%s: %v", entry, err)
		return
	}
	defer cleanup()
	w.archive(ra, size, entry, depth+1)
}

// spool makes r randomly accessible: in memory when small, otherwise in a
// temp file that cleanup removes.
func (w *walker) spool(r io.Reader, size int64) (io.ReaderAt, func(), error) {
	if size <= inMemoryThreshold {
		b, err := io.ReadAll(io.LimitReader(r, size))
		if err != nil {
			return nil, nil, fmt.Errorf("read archive: %w", err)
		}
		return bytes.NewReader(b), func() {}, nil
	}
	f, err := os.CreateTemp(w.tempDir, "heimdall-evidence-*")
	if err != nil {
		return nil, nil, fmt.Errorf("spool archive: %w", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
	if _, err := io.CopyN(f, r, size); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("spool archive: %w", err)
	}
	return f, cleanup, nil
}

func (w *walker) gap(format string, args ...any) {
	w.res.Gaps = append(w.res.Gaps, fmt.Sprintf(format, args...))
}
