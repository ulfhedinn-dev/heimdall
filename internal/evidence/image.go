package evidence

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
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
	Entries     int      // archive and compressed-stream entries searched
}

// ImageSource inspects an image's filesystem for a rule.
type ImageSource interface {
	Inspect(ctx context.Context, imageRef, digest string, auth authn.Authenticator, rule *Rule) (ImageResult, error)
}

// Limits on what is searched, so a hostile or huge image cannot exhaust the
// node. Content beyond a limit is reported as a gap (verdict Unknown). At most
// one archive per nesting level is spooled to disk at a time, so temp space is
// bounded by maxArchiveBytes + maxDepth*maxNestedBytes.
const (
	maxArchiveBytes   = 512 << 20 // one archive in the image filesystem
	maxNestedBytes    = 256 << 20 // one archive or decompressed stream inside another
	maxCentralDir     = 64 << 20  // zip central directory (~300k entries), parsed in memory
	maxDepth          = 5         // archives and compressed streams inside each other
	inMemoryThreshold = 16 << 20  // spool larger archives to a temp file
)

// maxScannedBytes bounds everything read for one image, uncompressed. A
// variable so tests can lower it.
var maxScannedBytes int64 = 8 << 30

// RegistryImageSource pulls the image from its registry and walks the
// flattened filesystem (whiteouts applied). Every regular file is searched.
// Containers are recognised by their content, not their name, and searched
// inside: zip archives (jar, war, ear, zip …), gzip, bzip2, xz and zstd
// streams, and tar archives.
type RegistryImageSource struct {
	// Platform selects the image of a multi-arch index; it should match the
	// scanner's.
	Platform v1.Platform
	// TempDir holds large archives while they are searched. Empty means
	// heimdall-evidence in the OS temp directory.
	TempDir string
}

func (s *RegistryImageSource) tempDir() string {
	if s.TempDir != "" {
		return s.TempDir
	}
	return filepath.Join(os.TempDir(), "heimdall-evidence")
}

// ResetTempDir removes spooled archives left behind by a crash and recreates
// the directory. Call it once at startup.
func (s *RegistryImageSource) ResetTempDir() error {
	dir := s.tempDir()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o700)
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
		tempDir: s.tempDir(),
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
		if w.rule.excluded(p) {
			continue
		}
		w.res.Files++
		if err := w.content(tr, hdr.Size, p, 0); err != nil {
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

// kind is what a stream's first bytes say it is.
type kind int

const (
	kindPlain kind = iota
	kindZip
	kindGzip
	kindBzip2
	kindXz
	kindZstd
	kindTar
)

func sniff(b []byte) kind {
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")), bytes.HasPrefix(b, []byte("PK\x05\x06")):
		return kindZip
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		return kindGzip
	case bytes.HasPrefix(b, []byte("BZh")):
		return kindBzip2
	case bytes.HasPrefix(b, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return kindXz
	case bytes.HasPrefix(b, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return kindZstd
	case len(b) >= 262 && bytes.Equal(b[257:262], []byte("ustar")):
		return kindTar
	}
	return kindPlain
}

// content searches one stream: plainly, or by descending into it when its
// first bytes show an archive or compressed stream. size is -1 when unknown.
// Only I/O errors of the image itself are returned; problems with nested
// content are recorded as gaps.
func (w *walker) content(r io.Reader, size int64, where string, depth int) error {
	br := bufio.NewReaderSize(r, 512)
	head, _ := br.Peek(262)
	k := sniff(head)
	if k == kindPlain {
		return w.search(br, where)
	}
	if depth >= maxDepth {
		w.gap("%s: nested deeper than %d archives or compressed streams, not searched", where, maxDepth)
		return nil
	}
	switch k {
	case kindZip:
		limit := int64(maxNestedBytes)
		if depth == 0 {
			limit = maxArchiveBytes
		}
		if size > limit {
			w.gap("%s: archive larger than %d MiB not searched", where, limit>>20)
			return nil
		}
		ra, n, cleanup, err := w.spool(br, size, limit)
		if err != nil {
			w.gap("%s: %v", where, err)
			return nil
		}
		defer cleanup()
		w.zip(ra, n, where, depth+1)
	case kindTar:
		w.tar(br, where, depth+1)
	default:
		dr, closer, err := decompress(k, br)
		if err != nil {
			w.gap("%s: unreadable compressed stream (%v)", where, err)
			return nil
		}
		defer closer()
		w.res.Entries++
		if err := w.content(dr, -1, where+"!/", depth+1); err != nil {
			w.gap("%s: %v", where, err)
		}
	}
	return nil
}

func decompress(k kind, r io.Reader) (io.Reader, func(), error) {
	switch k {
	case kindGzip:
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return gz, func() { _ = gz.Close() }, nil
	case kindBzip2:
		return bzip2.NewReader(r), func() {}, nil
	case kindXz:
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return xr, func() {}, nil
	case kindZstd:
		zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
		if err != nil {
			return nil, nil, err
		}
		return zr, zr.Close, nil
	}
	return nil, nil, fmt.Errorf("unsupported stream")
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

// zip searches the entries of a zip archive (jar, war, ear, zip …).
func (w *walker) zip(ra io.ReaderAt, size int64, where string, depth int) {
	if cd, ok := zipCentralDirSize(ra, size); ok && cd > maxCentralDir {
		w.gap("%s: archive directory larger than %d MiB not searched", where, maxCentralDir>>20)
		return
	}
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
		rc, err := f.Open()
		if err != nil {
			w.gap("%s: unreadable entry (%v)", entry, err)
			continue
		}
		w.res.Entries++
		if err := w.content(rc, int64(f.UncompressedSize64), entry, depth); err != nil {
			w.gap("%s: %v", entry, err)
		}
		_ = rc.Close()
	}
}

// tar searches the regular files of a tar archive.
func (w *walker) tar(r io.Reader, where string, depth int) {
	tr := tar.NewReader(r)
	for {
		if w.ctx.Err() != nil {
			return
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			w.gap("%s: unreadable tar archive (%v)", where, err)
			return
		}
		if hdr.Typeflag != tar.TypeReg || w.rule.excluded(hdr.Name) {
			continue
		}
		entry := where + "!/" + hdr.Name
		w.res.Entries++
		if err := w.content(tr, hdr.Size, entry, depth); err != nil {
			w.gap("%s: %v", entry, err)
		}
	}
}

// spool makes r randomly accessible: in memory when small, otherwise in a
// temp file that cleanup removes. size is -1 when unknown; more than limit
// bytes is an error. It returns the number of bytes spooled.
func (w *walker) spool(r io.Reader, size, limit int64) (io.ReaderAt, int64, func(), error) {
	if size >= 0 && size <= inMemoryThreshold {
		b, err := io.ReadAll(io.LimitReader(r, size))
		if err != nil {
			return nil, 0, nil, fmt.Errorf("read archive: %w", err)
		}
		return bytes.NewReader(b), int64(len(b)), func() {}, nil
	}
	if err := os.MkdirAll(w.tempDir, 0o700); err != nil {
		return nil, 0, nil, fmt.Errorf("spool archive: %w", err)
	}
	f, err := os.CreateTemp(w.tempDir, "spool-*")
	if err != nil {
		return nil, 0, nil, fmt.Errorf("spool archive: %w", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if err != nil {
		cleanup()
		return nil, 0, nil, fmt.Errorf("spool archive: %w", err)
	}
	if n > limit {
		cleanup()
		return nil, 0, nil, fmt.Errorf("archive larger than %d MiB not searched", limit>>20)
	}
	return f, n, cleanup, nil
}

// zipCentralDirSize reads the central directory size from the end of a zip
// archive (including zip64), so a huge directory is refused before
// archive/zip parses it into memory. ok is false when it can't be read; the
// zip reader then reports the problem.
func zipCentralDirSize(ra io.ReaderAt, size int64) (uint64, bool) {
	const eocdLen, maxComment = 22, 65535
	tail := min(size, eocdLen+maxComment)
	buf := make([]byte, tail)
	if _, err := ra.ReadAt(buf, size-tail); err != nil && !errors.Is(err, io.EOF) {
		return 0, false
	}
	i := bytes.LastIndex(buf, []byte("PK\x05\x06"))
	if i < 0 || len(buf)-i < eocdLen {
		return 0, false
	}
	cd := uint64(binary.LittleEndian.Uint32(buf[i+12:]))
	if cd != 0xffffffff {
		return cd, true
	}
	// zip64: the locator sits just before the end record.
	locAt := size - tail + int64(i) - 20
	loc := make([]byte, 20)
	if locAt < 0 {
		return 0, false
	}
	if _, err := ra.ReadAt(loc, locAt); err != nil || !bytes.HasPrefix(loc, []byte("PK\x06\x07")) {
		return 0, false
	}
	rec := make([]byte, 56)
	off := int64(binary.LittleEndian.Uint64(loc[8:]))
	if off < 0 || off > size-56 {
		return 0, false
	}
	if _, err := ra.ReadAt(rec, off); err != nil || !bytes.HasPrefix(rec, []byte("PK\x06\x06")) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(rec[40:]), true
}

func (w *walker) gap(format string, args ...any) {
	w.res.Gaps = append(w.res.Gaps, fmt.Sprintf(format, args...))
}
