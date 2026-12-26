package evidence

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/ulfhedinn-dev/heimdall/internal/elfdeps"
)

// maxLinkageScript bounds a script that is searched.
const maxLinkageScript = 1 << 20

// scriptExt are file extensions searched as scripts even without a "#!" line
// (Python, Perl, Ruby, JavaScript, PHP, Lua and shell sources).
var scriptExt = []string{".py", ".pl", ".pm", ".rb", ".js", ".mjs", ".cjs", ".php", ".lua", ".sh", ".bash"}

// InspectLinkage implements LinkageSource. The image is pulled by digest for
// the platform and its filesystem streamed once. Every regular file is
// recognised by its content: an ELF file is spooled to a temp file (the
// reader needs random access), read and deleted before the next one; a script
// ("#!" or a script extension, up to 1 MiB) is searched in memory.
func (s *RegistryImageSource) InspectLinkage(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, q LinkageQuery, lim LinkageLimits) (LinkageImage, error) {
	ref, err := name.ParseReference(imageRef, name.WeakValidation)
	if err != nil {
		return LinkageImage{}, fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}
	pinned, err := name.NewDigest(ref.Context().Name()+"@"+digest, name.WeakValidation)
	if err != nil {
		return LinkageImage{}, fmt.Errorf("pin %q to %q: %w", imageRef, digest, err)
	}
	if auth == nil {
		auth = authn.Anonymous
	}
	img, err := remote.Image(pinned, remote.WithContext(ctx), remote.WithAuth(auth), remote.WithPlatform(plat))
	if err != nil {
		return LinkageImage{}, fmt.Errorf("fetch image: %w", err)
	}
	var res LinkageImage
	// The image config says what the container runs when the pod does not
	// override it.
	if cfg, err := img.ConfigFile(); err != nil {
		return LinkageImage{}, fmt.Errorf("read image config: %w", err)
	} else {
		text := strings.Join(slices.Concat(cfg.Config.Entrypoint, cfg.Config.Cmd, cfg.Config.Env, cfg.Config.Shell), "\n")
		if cfg.Config.Healthcheck != nil {
			text += "\n" + strings.Join(cfg.Config.Healthcheck.Test, " ")
		}
		res.ConfigMentions = mentioned([]byte(text), q.Terms)
	}
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	if err := s.readLinkage(ctx, tar.NewReader(fs), q, lim, &res); err != nil {
		return LinkageImage{}, err
	}
	return res, nil
}

// mentioned returns the terms contained in b.
func mentioned(b []byte, terms []string) []string {
	var out []string
	for _, t := range terms {
		if t != "" && bytes.Contains(b, []byte(t)) {
			out = append(out, t)
		}
	}
	return out
}

func (s *RegistryImageSource) readLinkage(ctx context.Context, tr *tar.Reader, q LinkageQuery, lim LinkageLimits, res *LinkageImage) error {
	if err := os.MkdirAll(s.tempDir(), 0o700); err != nil {
		return fmt.Errorf("spool file: %w", err)
	}
	interp := map[string]bool{}
	var spooled int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read image filesystem: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size < 4 {
			continue
		}
		p := "/" + path.Clean("/" + hdr.Name)[1:]
		head := make([]byte, 4)
		if _, err := io.ReadFull(tr, head); err != nil {
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s could not be read: %v", p, err))
			continue
		}
		res.Scanned++
		switch {
		case string(head) == "\x7fELF":
			if hdr.Size > lim.MaxFileBytes {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s (%d MiB) is larger than the %d MiB limit and was not read", p, hdr.Size>>20, lim.MaxFileBytes>>20))
				continue
			}
			if spooled+hdr.Size > lim.MaxImageBytes {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s and later files were not read: the %d MiB image limit was reached", p, lim.MaxImageBytes>>20))
				return nil
			}
			spooled += hdr.Size
			f, err := s.readELF(p, head, tr, hdr.Size, q)
			if err != nil {
				res.Unreadable = append(res.Unreadable, fmt.Sprintf("%s: %v", p, err))
				continue
			}
			res.Files = append(res.Files, f)
		case string(head[:2]) == "#!" || (hdr.Size <= maxLinkageScript && slices.ContainsFunc(scriptExt, func(e string) bool { return strings.HasSuffix(hdr.Name, e) })):
			if hdr.Size > maxLinkageScript {
				res.Gaps = append(res.Gaps, fmt.Sprintf("script %s (%d KiB) is larger than %d KiB and was not searched", p, hdr.Size>>10, maxLinkageScript>>10))
				continue
			}
			body, err := io.ReadAll(io.LimitReader(tr, hdr.Size-4))
			if err != nil {
				res.Gaps = append(res.Gaps, fmt.Sprintf("script %s could not be read: %v", p, err))
				continue
			}
			body = append(head, body...)
			if string(head[:2]) == "#!" {
				if in := shebangInterpreter(body); in != "" {
					interp[in] = true
				}
			}
			if m := mentioned(body, q.Terms); len(m) > 0 {
				res.Scripts = append(res.Scripts, LinkageScript{Path: p, Mentions: m})
			}
		}
	}
	for in := range interp {
		res.Interpreters = append(res.Interpreters, in)
	}
	sort.Strings(res.Interpreters)
	return nil
}

// shebangInterpreter returns the program a "#!" line runs: "/usr/bin/env
// python3" and "/usr/bin/python3" both give "python3".
func shebangInterpreter(body []byte) string {
	line, _, _ := bytes.Cut(body, []byte("\n"))
	fields := strings.Fields(strings.TrimPrefix(string(line), "#!"))
	for i, f := range fields {
		if base := path.Base(f); base != "env" && !strings.HasPrefix(f, "-") {
			return base
		} else if base == "env" && i == len(fields)-1 {
			return ""
		}
	}
	return ""
}

func (s *RegistryImageSource) readELF(p string, head []byte, r io.Reader, size int64, q LinkageQuery) (LinkageFile, error) {
	f, err := os.CreateTemp(s.tempDir(), "elf-*")
	if err != nil {
		return LinkageFile{}, fmt.Errorf("spool file: %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if _, err := f.Write(head); err != nil {
		return LinkageFile{}, fmt.Errorf("spool file: %w", err)
	}
	if _, err := io.Copy(f, io.LimitReader(r, size-int64(len(head)))); err != nil {
		return LinkageFile{}, fmt.Errorf("spool file: %w", err)
	}
	info, err := elfdeps.Read(f, size, q.Terms)
	if err != nil {
		return LinkageFile{}, err
	}
	out := LinkageFile{Path: p, Soname: info.Soname, Needed: info.Needed, Executable: info.Executable, Static: info.Static, Mentions: info.Mentions}
	for _, imp := range info.Imports {
		if matchesAny(q.Symbols, imp) {
			out.Imports = append(out.Imports, imp)
		}
	}
	return out, nil
}

func matchesAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if p == s || (strings.HasSuffix(p, "*") && strings.HasPrefix(s, strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}
