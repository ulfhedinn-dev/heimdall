package evidence

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/ulfhedinn-dev/heimdall/internal/gobin"
)

// InspectGoBinaries implements GoBinarySource. The image is pulled by digest
// for the platform and its filesystem streamed once. Each executable ELF
// file within the size limit is spooled to a temp file (build info needs
// random access), read, answered and deleted before the next one, so at most
// one binary is on disk.
func (s *RegistryImageSource) InspectGoBinaries(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, queries []GoQuery, lim GoLimits) (GoImage, error) {
	ref, err := name.ParseReference(imageRef, name.WeakValidation)
	if err != nil {
		return GoImage{}, fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}
	pinned, err := name.NewDigest(ref.Context().Name()+"@"+digest, name.WeakValidation)
	if err != nil {
		return GoImage{}, fmt.Errorf("pin %q to %q: %w", imageRef, digest, err)
	}
	if auth == nil {
		auth = authn.Anonymous
	}
	img, err := remote.Image(pinned, remote.WithContext(ctx), remote.WithAuth(auth), remote.WithPlatform(plat))
	if err != nil {
		return GoImage{}, fmt.Errorf("fetch image: %w", err)
	}
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	return s.readGoBinaries(ctx, tar.NewReader(fs), queries, lim)
}

func (s *RegistryImageSource) readGoBinaries(ctx context.Context, tr *tar.Reader, queries []GoQuery, lim GoLimits) (GoImage, error) {
	var res GoImage
	var spooled int64
	if err := os.MkdirAll(s.tempDir(), 0o700); err != nil {
		return GoImage{}, fmt.Errorf("spool binary: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return GoImage{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return GoImage{}, fmt.Errorf("read image filesystem: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Mode&0o111 == 0 || hdr.Size < 64 {
			continue
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(tr, head); err != nil || string(head) != "\x7fELF" {
			continue
		}
		p := "/" + path.Clean("/" + hdr.Name)[1:]
		if hdr.Size > lim.MaxBinaryBytes {
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s (%d MiB) is larger than the %d MiB limit and was not read", p, hdr.Size>>20, lim.MaxBinaryBytes>>20))
			continue
		}
		if spooled+hdr.Size > lim.MaxImageBytes {
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s and later executables were not read: the %d MiB image limit was reached", p, lim.MaxImageBytes>>20))
			break
		}
		spooled += hdr.Size
		b, err := s.readOneBinary(p, head, tr, hdr.Size, queries)
		switch {
		case err == nil:
			res.Binaries = append(res.Binaries, b)
		case errors.Is(err, gobin.ErrNoBuildInfo):
			// Not a Go executable.
		default:
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s is a Go executable that could not be read: %v", p, err))
		}
	}
	return res, nil
}

func (s *RegistryImageSource) readOneBinary(p string, head []byte, r io.Reader, size int64, queries []GoQuery) (GoBinary, error) {
	f, err := os.CreateTemp(s.tempDir(), "gobin-*")
	if err != nil {
		return GoBinary{}, fmt.Errorf("spool binary: %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if _, err := f.Write(head); err != nil {
		return GoBinary{}, fmt.Errorf("spool binary: %w", err)
	}
	if _, err := io.Copy(f, io.LimitReader(r, size-int64(len(head)))); err != nil {
		return GoBinary{}, fmt.Errorf("spool binary: %w", err)
	}
	info, err := gobin.Read(f)
	if err != nil {
		return GoBinary{}, err
	}
	return GoBinary{Path: p, Size: size, GoVersion: info.GoVersion, Results: EvalBinary(info, queries)}, nil
}
