package evidence

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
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

// InspectLinkage implements LinkageSource. The image is pulled by digest for
// the platform and its filesystem streamed once. Every regular file is
// recognised by its content: an ELF file is spooled to a temp file (the
// reader needs random access), read and deleted before the next one; every
// other file is streamed through the term search whatever its name or size.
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

// metadataPrefixes are files that list or describe installed files as text:
// the package databases, the loader cache, documentation and headers. They
// name every library of the image without using it, so they are not searched
// for library, symbol and program names (only for FFI markers).
var metadataPrefixes = []string{
	"/etc/ld.so.cache", "/var/cache/ldconfig/", "/var/lib/zypp/", "/var/cache/zypp/", "/etc/services", "/var/lib/dpkg/", "/lib/apk/db/", "/var/lib/rpm/", "/usr/lib/sysimage/rpm/", "/var/lib/apt/",
	"/usr/share/doc/", "/usr/share/man/", "/usr/share/info/", "/usr/share/licenses/", "/usr/include/", "/usr/lib/pkgconfig/",
	"/usr/lib64/pkgconfig/", "/usr/share/pkgconfig/",
}

// stdlibRoots are the standard library directories of scripting languages,
// with the version in the path. They mention ctypes, find_library and library
// names because they are the FFI machinery, which does nothing until an
// application script calls it, and that script is searched. The roots are
// exact on purpose: Debian's /usr/lib/python3/ and /usr/share/perl5/ are where
// applications and third-party packages install.
var stdlibRoots = []*regexp.Regexp{
	regexp.MustCompile(`^/usr(/local)?/lib(64)?/python3\.[0-9]+/`),
	regexp.MustCompile(`^/usr(/local)?/lib(64)?/pypy3[.0-9]*/`),
	regexp.MustCompile(`^/usr/share/perl/[0-9]`),
	regexp.MustCompile(`^/usr/lib/[a-z0-9_]+-linux-[a-z0-9]+/perl/[0-9]`),
	regexp.MustCompile(`^/usr(/local)?/(lib|lib64|share)/perl5/(core_perl/|[0-9])`),
	regexp.MustCompile(`^/usr/(lib|lib64)/ruby/[0-9]`),
}

// isThirdPartyDir reports whether a path component marks packages the image
// installs for applications: site-packages, dist-packages, vendor and site
// directories, gems and compiled extension directories.
func isThirdPartyDir(c string) bool {
	return strings.HasPrefix(c, "site-") || strings.HasPrefix(c, "site_") || strings.HasPrefix(c, "dist-") ||
		strings.HasPrefix(c, "vendor") || c == "gems" || c == "lib-dynload"
}

func isStdlib(p string) bool {
	if !slices.ContainsFunc(stdlibRoots, func(re *regexp.Regexp) bool { return re.MatchString(p) }) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(p, "/"), isThirdPartyDir)
}

func isMetadata(p string) bool {
	return slices.ContainsFunc(metadataPrefixes, func(pre string) bool { return p == pre || strings.HasPrefix(p, pre) })
}

func (s *RegistryImageSource) readLinkage(ctx context.Context, tr *tar.Reader, q LinkageQuery, lim LinkageLimits, res *LinkageImage) error {
	if err := os.MkdirAll(s.tempDir(), 0o700); err != nil {
		return fmt.Errorf("spool file: %w", err)
	}
	// Every regular file that is not an ELF file is searched for the terms
	// and the FFI markers, streamed, whatever its size or name. The search
	// is case-insensitive; the matcher reports lowercase patterns.
	original := map[string]string{}
	var all []string
	for _, t := range slices.Concat(q.Terms, q.FFI) {
		if t != "" {
			original[strings.ToLower(t)] = t
			all = append(all, t)
		}
	}
	isFFI := map[string]bool{}
	for _, t := range q.FFI {
		isFFI[t] = true
	}
	m := newMatcher(all)
	ffiOnly := newMatcher(q.FFI)
	byPath := map[string]int{}
	interp := map[string]bool{}
	var spooled, searched int64
	maxSearched := lim.MaxImageBytes * 4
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
		p := "/" + path.Clean("/" + hdr.Name)[1:]
		switch hdr.Typeflag {
		case tar.TypeReg:
		case tar.TypeLink:
			// A hard link is another name of an earlier file: an ELF file
			// keeps its linkage under the new name.
			if i, ok := byPath["/"+path.Clean("/" + hdr.Linkname)[1:]]; ok {
				alias := res.Files[i]
				alias.Path = p
				res.Files = append(res.Files, alias)
			}
			continue
		case tar.TypeDir, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader:
			continue // no content of its own (a hard link's content is its target's)
		default:
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s has the unsupported entry type %q and was not searched", p, string(hdr.Typeflag)))
			continue
		}
		if hdr.Size == 0 {
			continue
		}
		head := make([]byte, min(4, hdr.Size))
		if _, err := io.ReadFull(tr, head); err != nil {
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s could not be read: %v", p, err))
			continue
		}
		res.Scanned++
		if string(head) == "\x7fELF" {
			if hdr.Size > lim.MaxFileBytes {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s (%d MiB) is larger than the %d MiB limit and was not read", p, hdr.Size>>20, lim.MaxFileBytes>>20))
				continue
			}
			if spooled+hdr.Size > lim.MaxImageBytes {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s and later ELF files were not read: the %d MiB image limit was reached", p, lim.MaxImageBytes>>20))
				lim.MaxFileBytes = 0 // every later ELF file is a gap too
				continue
			}
			spooled += hdr.Size
			f, err := s.readELF(p, head, tr, hdr.Size, q)
			if err != nil {
				res.Unreadable = append(res.Unreadable, fmt.Sprintf("%s: %v", p, err))
				continue
			}
			byPath[p] = len(res.Files)
			res.Files = append(res.Files, f)
			continue
		}
		if searched+hdr.Size > maxSearched {
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s and later files were not searched: the %d MiB search limit was reached", p, maxSearched>>20))
			searched = maxSearched // keep reporting later files compactly
			continue
		}
		br := bufio.NewReader(io.MultiReader(bytes.NewReader(head), io.LimitReader(tr, hdr.Size-int64(len(head)))))
		if len(head) >= 2 && string(head[:2]) == "#!" {
			line, _ := br.Peek(256)
			if in := shebangInterpreter(line); in != "" {
				interp[in] = true
			}
		}
		if isStdlib(p) {
			res.StdlibFiles++
			if _, err := io.Copy(io.Discard, br); err != nil {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s could not be read: %v", p, err))
			}
			continue
		}
		mm := m
		if isMetadata(p) {
			mm = ffiOnly
			res.MetadataFiles++
		}
		found, n, err := mm.scan(br)
		searched += n
		if err != nil {
			res.Gaps = append(res.Gaps, fmt.Sprintf("%s could not be fully searched: %v", p, err))
		}
		var mentions []string
		ffi := false
		for _, f := range found {
			t := original[f]
			if isFFI[t] {
				ffi = true
			} else {
				mentions = append(mentions, t)
			}
		}
		if len(mentions) > 0 {
			res.Scripts = append(res.Scripts, LinkageScript{Path: p, Mentions: mentions})
		}
		if ffi {
			res.FFICount++
			if len(res.FFIFiles) < maxFFIListed {
				res.FFIFiles = append(res.FFIFiles, p)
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
