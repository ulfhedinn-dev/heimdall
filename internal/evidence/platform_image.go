package evidence

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// InspectPlatform implements PlatformSource. The image is pulled by digest for
// the given platform: for an index that selects the platform's manifest, and
// the os/architecture/variant come from that image's config. A single-platform
// image is returned as is whatever the platform asked for, so the caller
// compares the config's platform with the node's.
func (s *RegistryImageSource) InspectPlatform(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, libs []string) (PlatformImage, error) {
	ref, err := name.ParseReference(imageRef, name.WeakValidation)
	if err != nil {
		return PlatformImage{}, fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}
	pinned, err := name.NewDigest(ref.Context().Name()+"@"+digest, name.WeakValidation)
	if err != nil {
		return PlatformImage{}, fmt.Errorf("pin %q to %q: %w", imageRef, digest, err)
	}
	if auth == nil {
		auth = authn.Anonymous
	}
	img, err := remote.Image(pinned, remote.WithContext(ctx), remote.WithAuth(auth), remote.WithPlatform(plat))
	if err != nil {
		return PlatformImage{}, fmt.Errorf("fetch image: %w", err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return PlatformImage{}, fmt.Errorf("read image config: %w", err)
	}
	res := PlatformImage{OS: cfg.OS, Arch: cfg.Architecture, Variant: cfg.Variant}
	if len(libs) == 0 {
		return res, nil
	}
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	tr := tar.NewReader(fs)
	for {
		if err := ctx.Err(); err != nil {
			return PlatformImage{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return PlatformImage{}, fmt.Errorf("read image filesystem: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !hasPrefixAny(path.Base(hdr.Name), libs) {
			continue
		}
		p := "/" + strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		head := make([]byte, 5)
		if _, err := io.ReadFull(tr, head); err != nil || string(head[:4]) != "\x7fELF" || (head[4] != 1 && head[4] != 2) {
			res.Gaps = append(res.Gaps, p+" is not a readable ELF file")
			continue
		}
		res.Libs = append(res.Libs, LibClass{Path: p, Bits: int(head[4]) * 32})
	}
}

func hasPrefixAny(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
