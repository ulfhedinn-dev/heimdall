package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// LinkageRule covers a CVE in a native library (or a feature of one) by what
// the image's own ELF files link and import. The vulnerable code can only run
// when something loads the library, and for a feature-scoped CVE only when
// something calls the feature's entry points.
//
// It is NotAffected when, for the scanner's platform, no executable reaches
// the library through DT_NEEDED (or, for a feature-scoped CVE, no other ELF
// file imports an entry point), nothing names the library or an entry point as
// data (dlopen/dlsym), no package executable is named by a script, the image
// config or a pod, no scripting runtime has bindings to the library, and every
// file could be read. Everything else is Affected (a use was found) or
// Unknown (a use cannot be excluded).
type LinkageRule struct {
	ID      string
	Version int
	// VulnIDs and Packages select the findings the rule covers.
	VulnIDs  []string
	Packages []string
	// Libraries are the shared-object names (SONAME or file name) the
	// vulnerable packages ship. Files with these names are the library; they
	// are not consumers of themselves.
	Libraries []string
	// Stems are the library names without the version ("libssl.so"), searched
	// as data to find dlopen.
	Stems []string
	// Symbols are the entry points of the vulnerable feature. A name ending
	// in "*" is a prefix. With no Symbols the CVE is in the library as a
	// whole and loading it is enough.
	Symbols []string
	// Executables are programs of the vulnerable packages; a pod, script or
	// image config that names one can start the vulnerable code.
	Executables []string
	// OwnDirs are directory prefixes holding the vulnerable packages' own
	// plugins and modules. A file there that links the library but that no
	// executable reaches is loaded by the package's own code (only when the
	// library is loaded), so it is not treated as a plugin loaded by name.
	OwnDirs []string
	// StaticUnknown makes a statically linked executable Unknown. Set it
	// when the vulnerable code could be linked into any executable (a C
	// library).
	StaticUnknown bool
	// Condition describes the vulnerable use, for evidence lines.
	Condition string
	// NotCovered says what the evidence cannot see.
	NotCovered []string
	// Source is the advisory the entry was taken from. Verified says that a
	// person checked Libraries and Symbols against it; until then a
	// NotAffected verdict is never applied automatically.
	Source   string
	Verified bool
	// Justification is the OpenVEX justification for a NotAffected verdict.
	Justification string
}

// Covers reports whether the rule applies to a finding.
func (r *LinkageRule) Covers(vulnID, pkg string) bool {
	return slices.Contains(r.VulnIDs, vulnID) && slices.Contains(r.Packages, pkg)
}

func (r *LinkageRule) isLibrary(f *LinkageFile) bool {
	return (f.Soname != "" && slices.Contains(r.Libraries, f.Soname)) || slices.Contains(r.Libraries, path.Base(f.Path))
}

// inOwnDir reports whether a path is in one of the packages' own plugin
// directories. Their files are part of the package and name its programs and
// libraries in log strings and error messages.
func (r *LinkageRule) inOwnDir(p string) bool {
	return slices.ContainsFunc(r.OwnDirs, func(d string) bool { return strings.HasPrefix(p, d) })
}

// libDir matches a file directly in a system library directory
// (/usr/lib64/x.so, /usr/lib/x86_64-linux-gnu/x.so), not in a subdirectory.
var libDir = regexp.MustCompile(`^/(usr/)?lib(64)?/([a-z0-9_]+-linux-[a-z0-9]+/)?[^/]+$`)

// sameFamily reports whether a file is part of the library's own family: its
// name starts with a stem that names a shared object ("libssl.so": another
// version, libssl.so.1.1), or with another stem and the file is in a system
// library directory (the package's own libraries, libdcerpc.so.0 for Samba).
// A file elsewhere with such a name is not exempt.
func (r *LinkageRule) sameFamily(f *LinkageFile) bool {
	base := path.Base(f.Path)
	return slices.ContainsFunc(r.Stems, func(s string) bool {
		return strings.HasPrefix(base, s) && (strings.HasSuffix(s, ".so") || libDir.MatchString(f.Path))
	})
}

// terms are the names whose appearance as data matters for this rule: the
// library stems, the package programs and the entry points (a prefix without
// its "*").
func (r *LinkageRule) terms() map[string]bool {
	out := map[string]bool{}
	for _, t := range slices.Concat(r.Stems, r.Executables) {
		out[t] = true
	}
	for _, s := range r.Symbols {
		out[strings.TrimSuffix(s, "*")] = true
	}
	return out
}

func ownMentions(own map[string]bool, found []string) []string {
	var out []string
	for _, f := range found {
		if own[f] {
			out = append(out, f)
		}
	}
	return out
}

// matchSymbol reports whether a symbol is one of the rule's entry points.
func (r *LinkageRule) matchSymbol(s string) bool {
	for _, p := range r.Symbols {
		if p == s || (strings.HasSuffix(p, "*") && strings.HasPrefix(s, strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}

var linkageNotCovered = []string{
	"a statically linked or vendored copy of the library inside an executable",
	"a library name built at runtime, or loaded by short name (find_library(\"ssl\"), ffi_lib 'z') in an image with no scripting runtime",
	"names inside compressed archives (jars, wheels, zip apps, tarballs): only the files of the image filesystem are searched",
	"libraries found through RPATH or LD_LIBRARY_PATH under a name the image does not contain, and NEEDED entries that resolve to no file of the image",
	"programs a person starts in the container with a shell, or executables brought in by volumes",
}

var opensslQUIC = LinkageRule{
	ID:       "linkage-openssl-quic",
	Version:  1,
	VulnIDs:  []string{"CVE-2026-124709", "CVE-2026-107494", "CVE-2026-14456"},
	Packages: []string{"libssl3", "libssl3t64", "libopenssl3", "openssl-libs"},
	// The scanner reports the package; its library is libssl.
	Libraries: []string{"libssl.so.3", "libssl.so.4"},
	Stems:     []string{"libssl.so"},
	// The QUIC API of OpenSSL 3.2 and later (doc/man7/openssl-quic.pod).
	Symbols: []string{
		"OSSL_QUIC_*", "SSL_new_listener", "SSL_new_listener_from", "SSL_new_domain", "SSL_new_stream",
		"SSL_accept_stream", "SSL_accept_connection", "SSL_get_accept_stream_queue_len",
		"SSL_stream_conclude", "SSL_inject_net_dgram", "SSL_handle_events", "SSL_get_event_timeout",
		"SSL_get_conn_close_info", "SSL_set_incoming_stream_policy", "SSL_set_default_stream_mode",
		"SSL_get_stream_read_state", "SSL_get_stream_write_state", "SSL_get_stream_type", "SSL_get_stream_id",
		"SSL_is_listener", "SSL_is_domain", "SSL_get0_connection", "SSL_get0_listener", "SSL_get0_domain",
		"SSL_set_blocking_mode", "SSL_get_blocking_mode", "SSL_set1_initial_peer_addr",
		"SSL_new_from_listener", "SSL_listen", "SSL_poll", "SSL_shutdown_ex", "SSL_write_ex2", "SSL_stream_reset",
		"SSL_get_stream_read_error_code", "SSL_get_stream_write_error_code", "SSL_get_rpoll_descriptor",
		"SSL_get_wpoll_descriptor", "SSL_net_read_desired", "SSL_net_write_desired", "SSL_get_event_handling_mode",
		"SSL_set_event_handling_mode", "SSL_get_value_uint", "SSL_set_value_uint", "SSL_get_feature_request_uint",
		"SSL_set_feature_request_uint", "SSL_get_feature_peer_request_uint", "SSL_get_feature_negotiated_uint",
		// The TLS callback API third-party QUIC stacks (ngtcp2) use.
		"SSL_set_quic_tls_*", "SSL_get_quic_tls_*",
	},
	Condition:     "an application using OpenSSL's QUIC stack",
	NotCovered:    linkageNotCovered,
	Source:        "https://openssl-library.org/news/vulnerabilities/",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

var sambaLibs = LinkageRule{
	ID:       "linkage-samba-libldb",
	Version:  1,
	VulnIDs:  []string{"SUSE-SU-2026:6029-1"},
	Packages: []string{"samba", "samba-client-libs", "libldb2"},
	Libraries: []string{
		"libldb.so.2", "libsmbclient.so.0", "libsamba-util.so.0", "libsmbconf.so.0", "libsamba-hostconfig.so.0",
		"libndr.so.4", "libndr-samba.so.4", "libsamba-credentials.so.1", "libsamdb.so.0",
	},
	// Stems are the names of the package's own libraries: they are searched
	// as data (dlopen), and a file named like one is part of the package.
	Stems: []string{
		"libldb", "libsmbclient", "libsamba-", "libsmbconf", "libsmbldap", "libsmb-", "libndr", "libdcerpc", "libnetapi",
		"libsamdb", "libwbclient", "libgensec", "libauth-samba", "libcli-",
	},
	OwnDirs: []string{
		"/usr/lib64/ldb2/", "/usr/lib/ldb2/", "/usr/lib64/samba/", "/usr/lib/samba/",
		"/usr/lib/x86_64-linux-gnu/ldb/", "/usr/lib/aarch64-linux-gnu/ldb/",
		"/usr/lib/x86_64-linux-gnu/samba/", "/usr/lib/aarch64-linux-gnu/samba/",
	},
	Executables: []string{
		"smbclient", "rpcclient", "smbtree", "smbget", "smbcacls", "nmblookup", "samba-tool", "winbindd", "smbd", "nmbd",
		"ldbsearch", "ldbadd", "ldbmodify", "ldbdel", "ldbedit", "ldbrename",
	},
	Condition:     "an executable that loads the Samba or ldb libraries, or a Samba program",
	NotCovered:    linkageNotCovered,
	Source:        "https://www.suse.com/support/update/announcement/2026/suse-su-20266029-1/",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

var zlibGz = LinkageRule{
	ID:        "linkage-zlib-gzfile",
	Version:   1,
	VulnIDs:   []string{"CVE-2026-85091"},
	Packages:  []string{"zlib", "zlib1g", "libz1", "zlib-ng-compat"},
	Libraries: []string{"libz.so.1"},
	Stems:     []string{"libz.so"},
	// The gz file API (zlib.h); gz_vacate is internal to it.
	Symbols: []string{
		"gzopen", "gzopen64", "gzdopen", "gzbuffer", "gzsetparams", "gzread", "gzfread", "gzwrite", "gzfwrite",
		"gzprintf", "gzvprintf", "gzputs", "gzputc", "gzgets", "gzgetc", "gzungetc", "gzflush", "gzseek",
		"gzseek64", "gzrewind", "gztell", "gztell64", "gzoffset", "gzoffset64", "gzeof", "gzdirect",
		"gzclose", "gzclose_r", "gzclose_w", "gzerror", "gzclearerr", "gzgetc_",
	},
	Condition:     "an application using zlib's gz file API",
	NotCovered:    linkageNotCovered,
	Source:        "https://avd.aquasec.com/nvd/cve-2026-85091",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

// muslLibraries are the C library names of every architecture musl supports.
func muslLibraries() []string {
	var out []string
	for _, a := range []string{"x86_64", "aarch64", "armhf", "arm", "i386", "riscv64", "ppc64le", "s390x", "loongarch64", "mips", "mips64", "powerpc", "powerpc64"} {
		out = append(out, "libc.musl-"+a+".so.1", "ld-musl-"+a+".so.1")
	}
	return out
}

var muslRegcomp = LinkageRule{
	ID:        "linkage-musl-regcomp",
	Version:   1,
	VulnIDs:   []string{"CVE-2026-107891"},
	Packages:  []string{"musl"},
	Libraries: muslLibraries(),
	// No stems: every musl executable names its loader (ld-musl-*) as its
	// interpreter, and nothing loads the C library by name.
	Symbols: []string{"regcomp"},
	// Any executable can have musl linked in statically.
	StaticUnknown: true,
	Condition:     "a program compiling regular expressions with regcomp",
	NotCovered:    linkageNotCovered,
	Source:        "https://avd.aquasec.com/nvd/cve-2026-107891",
	Verified:      false,
	Justification: "vulnerable_code_not_in_execute_path",
}

// DefaultLinkageRules are the linkage rules shipped with Heimdall. Their
// entries are not yet verified against the advisories, so their verdicts are
// never applied automatically.
func DefaultLinkageRules() []LinkageRule {
	return []LinkageRule{opensslQUIC, sambaLibs, zlibGz, muslRegcomp}
}

// LinkageQuery says what to record about an image's ELF files, so one walk
// answers every rule.
type LinkageQuery struct {
	// Terms are searched as data in ELF sections, scripts and the image config.
	Terms []string
	// Symbols are the entry points whose imports are recorded; a name
	// ending in "*" is a prefix.
	Symbols []string
	// FFI are markers of code that loads libraries by a name it builds or
	// looks up (ctypes, find_library, ffi_lib ...). They are searched in
	// files other than ELF files.
	FFI []string
}

// ffiMarkers say that a file may load a library by a short or computed name.
var ffiMarkers = []string{
	"ctypes", "cffi", "find_library", "ffi_lib", "fiddle", "ffi.load", "ffi-napi", "node-ffi", "koffi",
	"native.load", "system.loadlibrary", "com/sun/jna", "com.sun.jna", "jna.library.path", "dynamiclibrary", "libloading", "dlopen", "dl.open", "loadlibrary",
}

// maxFFIListed is how many files with FFI markers are listed.
const maxFFIListed = 20

// LinkageFile is one ELF file of an image.
type LinkageFile struct {
	Path       string
	Soname     string
	Needed     []string
	Executable bool
	Static     bool
	Imports    []string // only the symbols of the query
	Mentions   []string // terms found as data
}

// LinkageScript is a script that names one of the terms.
type LinkageScript struct {
	Path     string
	Mentions []string
}

// LinkageImage is what an image's files show for a LinkageQuery.
type LinkageImage struct {
	Files          []LinkageFile
	Scripts        []LinkageScript // only scripts that mention a term
	Interpreters   []string        // distinct script interpreters, sorted
	FFIFiles       []string        // files other than ELF files with FFI markers (at most maxFFIListed)
	FFICount       int             // how many such files there are
	MetadataFiles  int             // package databases, documentation and headers not searched for names
	StdlibFiles    int             // scripting languages' own standard library files, not searched
	ConfigMentions []string        // terms found in the image config
	// Unreadable are ELF files that could not be read ("path: reason") and
	// Gaps other things not inspected. Either makes a verdict Unknown.
	Unreadable []string
	Gaps       []string
	Scanned    int // regular files looked at
}

// LinkageLimits bound the work done on one image.
type LinkageLimits struct {
	MaxFileBytes  int64 // larger ELF files are a gap
	MaxImageBytes int64 // reading stops here; the rest is a gap
}

// Defaults for LinkageLimits: sized for a Raspberry Pi (one file on disk at a time).
const (
	DefaultLinkageMaxFileBytes  = 256 << 20
	DefaultLinkageMaxImageBytes = 2 << 30
)

// LinkageSource reads the ELF files of an image for a platform. It must not
// keep the files.
type LinkageSource interface {
	InspectLinkage(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, q LinkageQuery, lim LinkageLimits) (LinkageImage, error)
}

// runtimeName matches the program names of scripting runtimes that can load
// native libraries through bindings or FFI.
var runtimeName = regexp.MustCompile(`^(python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|luajit[0-9.]*|java|dotnet)$`)

// buildTool matches the program names of compilers and build tools.
var buildTool = regexp.MustCompile(`^((x86_64|aarch64)-[a-z0-9-]+-)?(gcc|g\+\+|cc|cpp|c\+\+|c99|clang|tcc|make|gmake|pkg-config|pkgconf|cmake|ninja|ld|ld\.[a-z]+|as|go|rustc|cargo|javac)(-[0-9.]+)?$`)

// bindingDirs are path fragments of language bindings and their packages.
var bindingDirs = []string{"python", "site-packages", "dist-packages", "perl", "ruby", "gems", "node_modules", "/php", "lua", "jni", "/jvm/", "/java/", "dotnet"}

// LinkageImageVerdict is what an image alone shows for a rule (pods are not
// inspected): "Affected", "Unknown" or "NotAffected", with the lines behind
// it. It is for validation tools; the engine does the same and then adds the
// pod checks.
func LinkageImageVerdict(r *LinkageRule, img LinkageImage) (status string, lines []string) {
	v := evalLinkage(r, img)
	switch {
	case len(v.affected) > 0:
		return "Affected", v.affected
	case len(v.unknown) > 0:
		slices.Sort(v.unknown)
		return "Unknown", slices.Compact(v.unknown)
	}
	return "NotAffected", v.checked
}

// linkageVerdict is what an image shows for one rule.
type linkageVerdict struct {
	affected []string // uses found
	unknown  []string // uses that cannot be excluded
	checked  []string // what was searched, for the NotAffected evidence
}

func evalLinkage(rule *LinkageRule, img LinkageImage) linkageVerdict {
	var v linkageVerdict
	var providers []int
	for i := range img.Files {
		if rule.isLibrary(&img.Files[i]) {
			providers = append(providers, i)
		}
	}
	if len(providers) == 0 {
		v.unknown = append(v.unknown, fmt.Sprintf("none of %s was found among the %d ELF files read (the package may install it elsewhere)", strings.Join(rule.Libraries, ", "), len(img.Files)))
		return v
	}
	isProvider := func(i int) bool { return slices.Contains(providers, i) }

	// 1. Use through linking.
	if len(rule.Symbols) > 0 {
		for i := range img.Files {
			f := &img.Files[i]
			if isProvider(i) {
				continue
			}
			var hit []string
			for _, s := range f.Imports {
				if rule.matchSymbol(s) {
					hit = append(hit, s)
				}
			}
			if len(hit) > 0 {
				v.affected = append(v.affected, fmt.Sprintf("%s imports %s", f.Path, strings.Join(limit(hit, 6), ", ")))
			}
		}
		v.checked = append(v.checked, fmt.Sprintf("no ELF file other than the library imports any of its %d entry points (%s)", len(rule.Symbols), strings.Join(limit(rule.Symbols, 4), ", ")+", ..."))
	} else {
		reached, orphans := reachedBy(img, providers)
		v.affected = append(v.affected, reached...)
		ownDirs := 0
		for _, o := range orphans {
			if rule.inOwnDir(o) ||
				rule.sameFamily(&LinkageFile{Path: o}) {
				ownDirs++
				continue
			}
			v.unknown = append(v.unknown, fmt.Sprintf("%s links the library, but no executable reaches it (a plugin or module loaded by name?)", o))
		}
		check := "no executable reaches the library through DT_NEEDED, and every ELF file linking it is itself reached from an executable"
		if ownDirs > 0 {
			check += fmt.Sprintf(" (except %d file(s) that belong to the packages themselves, loaded only through the library)", ownDirs)
		}
		v.checked = append(v.checked, check)
	}

	// 2. Names as data: dlopen, dlsym and exec by name. The image search
	// covers the terms of every rule; only this rule's own count here.
	own := rule.terms()
	for i := range img.Files {
		f := &img.Files[i]
		// The library names itself, and so do its other versions (libssl.so.1.1).
		if isProvider(i) || rule.sameFamily(f) || rule.inOwnDir(f.Path) {
			continue
		}
		if m := ownMentions(own, f.Mentions); len(m) > 0 {
			v.unknown = append(v.unknown, fmt.Sprintf("%s contains %s (dlopen, dlsym or exec by name)", f.Path, strings.Join(limit(m, 4), ", ")))
		}
	}
	for _, s := range img.Scripts {
		if m := ownMentions(own, s.Mentions); len(m) > 0 {
			v.unknown = append(v.unknown, fmt.Sprintf("file %s contains %s", s.Path, strings.Join(limit(m, 4), ", ")))
		}
	}
	if m := ownMentions(own, img.ConfigMentions); len(m) > 0 {
		v.unknown = append(v.unknown, "the image config (command, environment or health check) contains "+strings.Join(limit(m, 4), ", "))
	}
	v.checked = append(v.checked, "no ELF file, script or image config names the library, an entry point or a package program as data")

	// 3. Scripting runtimes with bindings to the library.
	v.unknown = append(v.unknown, runtimeBindings(rule, img, providers)...)

	// 4. Statically linked executables, when the code could be in any of them.
	if rule.StaticUnknown {
		var static []string
		for _, f := range img.Files {
			if f.Static && f.Executable {
				static = append(static, f.Path)
			}
		}
		if len(static) > 0 {
			v.unknown = append(v.unknown, fmt.Sprintf("%d statically linked executable(s) may contain the code: %s", len(static), strings.Join(limit(static, 5), ", ")))
		}
	}

	// 4b. Headers and pkg-config files are not searched for names. With a
	// compiler or build tool in the image, a program can still be built
	// from them at runtime.
	if img.MetadataFiles > 0 {
		var tools []string
		for _, f := range img.Files {
			if b := path.Base(f.Path); buildTool.MatchString(b) {
				tools = append(tools, f.Path)
			}
		}
		if len(tools) > 0 {
			v.unknown = append(v.unknown, fmt.Sprintf("build tools are present (%s), so headers and pkg-config files, which were not searched for names, could be used to build a program", strings.Join(limit(tools, 3), ", ")))
		}
	}

	// 5. Things that could not be read.
	v.unknown = append(v.unknown, limit(img.Unreadable, 10)...)
	v.unknown = append(v.unknown, limit(img.Gaps, 10)...)
	sort.Strings(v.affected)
	return v
}

// reachedBy lists the executables that load a provider, directly or through
// other libraries ("exe -> lib -> provider"), and the "orphans": ELF files
// that link a provider (directly or through other files) but that no
// executable reaches. They can only be loaded by name, as a plugin or module
// (or by another file nothing reaches).
func reachedBy(img LinkageImage, providers []int) (reached, orphans []string) {
	byName := map[string][]int{}
	add := func(n string, i int) {
		if !slices.Contains(byName[n], i) {
			byName[n] = append(byName[n], i)
		}
	}
	for i, f := range img.Files {
		if f.Soname != "" {
			add(f.Soname, i)
		}
		base := path.Base(f.Path)
		add(base, i)
		// A NEEDED name without a version ("libmid.so") is a symlink to a
		// versioned file.
		if k := strings.Index(base, ".so"); k > 0 {
			add(base[:k+3], i)
		}
	}
	resolve := func(n string) []int { return byName[path.Base(n)] }
	parent := map[int]int{}
	var queue []int
	for i, f := range img.Files {
		if f.Executable {
			parent[i] = -1
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		for _, n := range img.Files[i].Needed {
			for _, j := range resolve(n) {
				if _, ok := parent[j]; !ok {
					parent[j] = i
					queue = append(queue, j)
				}
			}
		}
	}
	for _, p := range providers {
		if _, ok := parent[p]; !ok {
			continue
		}
		var chain []string
		for i := p; i >= 0; i = parent[i] {
			chain = append([]string{img.Files[i].Path}, chain...)
		}
		reached = append(reached, strings.Join(chain, " -> "))
	}
	// Files that link a provider, through any number of files.
	links := map[int]bool{}
	for _, p := range providers {
		links[p] = true
	}
	for changed := true; changed; {
		changed = false
		for i, f := range img.Files {
			if links[i] {
				continue
			}
			for _, n := range f.Needed {
				if slices.ContainsFunc(resolve(n), func(j int) bool { return links[j] }) {
					links[i], changed = true, true
					break
				}
			}
		}
	}
	for i, f := range img.Files {
		if _, isReached := parent[i]; links[i] && !isReached && !slices.Contains(providers, i) && !f.Executable {
			orphans = append(orphans, f.Path)
		}
	}
	sort.Strings(reached)
	sort.Strings(orphans)
	return reached, orphans
}

// runtimeBindings returns why a scripting runtime may use the library: the
// runtime itself needs it, or a binding module for a runtime does.
func runtimeBindings(rule *LinkageRule, img LinkageImage, providers []int) []string {
	var runtimes []string
	for _, f := range img.Files {
		if f.Executable && runtimeName.MatchString(path.Base(f.Path)) {
			runtimes = append(runtimes, f.Path)
		}
	}
	for _, in := range img.Interpreters {
		if runtimeName.MatchString(in) {
			runtimes = append(runtimes, "script interpreter "+in)
		}
	}
	if len(runtimes) == 0 {
		return nil
	}
	var out []string
	if img.FFICount > 0 {
		out = append(out, fmt.Sprintf("a scripting runtime is present (%s) and %d file(s) use FFI or load libraries by name, which can reach the library under a short name: %s",
			strings.Join(limit(runtimes, 2), ", "), img.FFICount, strings.Join(limit(img.FFIFiles, 3), ", ")))
	}
	for i, f := range img.Files {
		if slices.Contains(providers, i) {
			continue
		}
		needs := slices.ContainsFunc(f.Needed, func(n string) bool { return slices.Contains(rule.Libraries, n) })
		if !needs {
			continue
		}
		lower := strings.ToLower(f.Path)
		if (f.Executable && runtimeName.MatchString(path.Base(f.Path))) || slices.ContainsFunc(bindingDirs, func(d string) bool { return strings.Contains(lower, d) }) {
			out = append(out, fmt.Sprintf("%s links the library and belongs to a scripting runtime (%s)", f.Path, strings.Join(limit(runtimes, 2), ", ")))
		}
	}
	return out
}

// LinkageQueryFor builds the query that answers all of the rules in one read
// of an image.
func LinkageQueryFor(rules []*LinkageRule) LinkageQuery { return linkageQuery(rules) }

// linkageQuery builds the query that answers all rules.
func linkageQuery(rules []*LinkageRule) LinkageQuery {
	var q LinkageQuery
	for _, r := range rules {
		q.Terms = append(q.Terms, r.Stems...)
		q.Terms = append(q.Terms, r.Executables...)
		q.Symbols = append(q.Symbols, r.Symbols...)
		for _, s := range r.Symbols {
			q.Terms = append(q.Terms, strings.TrimSuffix(s, "*"))
		}
	}
	q.FFI = slices.Clone(ffiMarkers)
	slices.Sort(q.Terms)
	q.Terms = slices.Compact(q.Terms)
	slices.Sort(q.Symbols)
	q.Symbols = slices.Compact(q.Symbols)
	return q
}

// assessLinkage assesses every finding the linkage rules cover.
func (e *Engine) assessLinkage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report, auth authn.Authenticator) {
	var rules []*LinkageRule
	covered := map[*LinkageRule][]int{}
	for i := range e.LinkageRules {
		r := &e.LinkageRules[i]
		for j, f := range rep.Findings {
			if r.Covers(f.VulnID, f.PackageName) {
				covered[r] = append(covered[r], j)
			}
		}
		if len(covered[r]) > 0 {
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		return
	}
	q := linkageQuery(rules)
	var gaps []string
	nodes := NodeResult{}
	if e.Pods != nil {
		nodes = e.Pods.Nodes(ctx, inv.Spec.Pods)
	}
	gaps = append(gaps, nodes.Gaps...)
	if len(nodes.Nodes) == 0 {
		gaps = append(gaps, "no running pod to inspect")
	}
	for _, n := range nodes.Nodes {
		if n.OS != e.ScanPlatform.OS || n.Arch != e.ScanPlatform.Architecture {
			gaps = append(gaps, fmt.Sprintf("node %s runs %s/%s but the image was read for %s/%s", n.Name, n.OS, n.Arch, e.ScanPlatform.OS, e.ScanPlatform.Architecture))
		}
	}
	var img LinkageImage
	var imgErr error
	switch {
	case e.ScanPlatform.OS == "" || e.ScanPlatform.Architecture == "":
		imgErr = fmt.Errorf("scan platform unknown")
	case e.LinkageImages == nil:
		imgErr = fmt.Errorf("no image source configured")
	default:
		img, imgErr = e.linkageImage(ctx, inv, auth, q)
	}
	for _, r := range rules {
		a := e.judgeLinkage(ctx, inv, r, img, imgErr, gaps, nodes.Namespaces)
		log.FromContext(ctx).Info("linkage rule assessed", "rule", r.ID, "image", inv.Spec.ImageRef, "status", a.Status, "applied", a.Applied)
		for _, j := range covered[r] {
			// Keep a verdict another rule already reached, unless this rule
			// found a use (Affected always wins).
			if old := rep.Findings[j].Assessment; old != nil && old.Status != scanner.AssessmentUnknown && a.Status != scanner.AssessmentAffected {
				continue
			}
			v := a
			v.Evidence = slices.Clone(a.Evidence)
			rep.Findings[j].Assessment = &v
		}
	}
}

func (e *Engine) judgeLinkage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, r *LinkageRule, img LinkageImage, imgErr error, gaps, namespaces []string) scanner.Assessment {
	a := scanner.Assessment{Rule: r.ID, RuleVersion: r.Version, AssessedAt: e.now()}
	var v linkageVerdict
	if imgErr != nil {
		v.unknown = append(v.unknown, "image not read: "+imgErr.Error())
	} else {
		v = evalLinkage(r, img)
	}
	// A pod, its image config or its environment that starts a package program.
	if len(r.Executables) > 0 && e.Pods != nil {
		pr := e.Pods.Inspect(ctx, inv.Spec.Pods, &Rule{ID: r.ID, Condition: r.Condition, Patterns: r.Executables, Words: true})
		for _, h := range pr.Hits {
			v.affected = append(v.affected, fmt.Sprintf("%s names %q", h.Where, h.Pattern))
		}
		v.unknown = append(v.unknown, pr.Gaps...)
	}
	// A pod, its image config or its environment that names the library
	// (LD_PRELOAD, LD_LIBRARY_PATH, a mounted config).
	if e.Pods != nil && len(r.Stems) > 0 {
		pr := e.Pods.Inspect(ctx, inv.Spec.Pods, &Rule{ID: r.ID, Condition: r.Condition, Patterns: r.Stems})
		for _, h := range pr.Hits {
			v.unknown = append(v.unknown, fmt.Sprintf("%s names %q (the library may be loaded by name)", h.Where, h.Pattern))
		}
		v.unknown = append(v.unknown, pr.Gaps...)
	}
	v.unknown = append(v.unknown, gaps...)
	slices.Sort(v.unknown)
	v.unknown = slices.Compact(v.unknown)
	head := fmt.Sprintf("%s (source %s)", r.Condition, r.Source)
	switch {
	case len(v.affected) > 0:
		a.Status = scanner.AssessmentAffected
		a.Evidence = append([]string{head + " not ruled out:"}, limit(v.affected, maxListed)...)
	case len(v.unknown) > 0:
		a.Status = scanner.AssessmentUnknown
		a.Evidence = append([]string{"could not rule out " + head + ":"}, limit(v.unknown, maxListed)...)
	default:
		a.Status = scanner.AssessmentNotAffected
		a.Justification = r.Justification
		a.Evidence = append([]string{fmt.Sprintf("no use of %s found (platform %s/%s, %d ELF files read):", r.Condition, e.ScanPlatform.OS, e.ScanPlatform.Architecture, len(img.Files))}, v.checked...)
		if img.MetadataFiles > 0 {
			a.Evidence = append(a.Evidence, fmt.Sprintf("%d package database, loader cache, documentation and header file(s) were not searched for names (they list every installed library)", img.MetadataFiles))
		}
		for _, nc := range r.NotCovered {
			a.Evidence = append(a.Evidence, "not covered: "+nc)
		}
		if img.StdlibFiles > 0 {
			a.Evidence = append(a.Evidence, fmt.Sprintf("%d file(s) of scripting languages' standard libraries were not searched (they hold the FFI machinery; application scripts are searched)", img.StdlibFiles))
		}
		if !r.Verified {
			a.Evidence = append(a.Evidence, "this table entry is not yet verified against the advisory, so the verdict is not applied automatically")
		}
		a.Applied = r.Verified && e.applies(r.ID, namespaces)
	}
	return a
}

// linkageImage reads the image's ELF files, with the same caching, failure
// backoff and one-at-a-time limit as the other image searches.
func (e *Engine) linkageImage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, q LinkageQuery) (LinkageImage, error) {
	h := sha256.New()
	for _, t := range q.Terms {
		fmt.Fprintln(h, "t", t)
	}
	for _, s := range q.Symbols {
		fmt.Fprintln(h, "s", s)
	}
	for _, s := range q.FFI {
		fmt.Fprintln(h, "f", s)
	}
	key := fmt.Sprintf("linkage|%s|%s/%s|%d|%s", inv.Spec.ImageDigest, e.ScanPlatform.OS, e.ScanPlatform.Architecture, linkageEngineVersion, hex.EncodeToString(h.Sum(nil)[:8]))
	if res, err, ok := e.lcached(key); ok {
		return res, err
	}
	timeout := e.ImageTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ictx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	e.slotOnce.Do(func() { e.slot = make(chan struct{}, 1) })
	select {
	case e.slot <- struct{}{}:
		defer func() { <-e.slot }()
	case <-ictx.Done():
		return LinkageImage{}, fmt.Errorf("another image search is still running")
	}
	if res, err, ok := e.lcached(key); ok {
		return res, err
	}
	lim := e.LinkageLimits
	if lim.MaxFileBytes <= 0 {
		lim.MaxFileBytes = DefaultLinkageMaxFileBytes
	}
	if lim.MaxImageBytes <= 0 {
		lim.MaxImageBytes = DefaultLinkageMaxImageBytes
	}
	res, err := e.LinkageImages.InspectLinkage(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth, e.ScanPlatform, q, lim)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lcache == nil || len(e.lcache) >= maxCachedImages {
		e.lcache = map[string]LinkageImage{}
	}
	if e.failures == nil || len(e.failures) >= maxCachedImages {
		e.failures = map[string]time.Time{}
	}
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		if ctx.Err() == nil { // a cancelled run says nothing about the image
			e.failures[key] = e.now()
		}
		return LinkageImage{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	delete(e.failures, key)
	e.lcache[key] = res
	return res, nil
}

// linkageEngineVersion is bumped when the image reading or the evaluation
// changes, so cached results are recomputed.
const linkageEngineVersion = 10

func (e *Engine) lcached(key string) (LinkageImage, error, bool) { //nolint:revive // the bool reports a cache hit
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.lcache[key]; ok {
		return res, nil, true
	}
	if at, ok := e.failures[key]; ok && e.now().Sub(at) < failureBackoff {
		return LinkageImage{}, fmt.Errorf("search failed at %s; retried after %s", at.UTC().Format(time.RFC3339), failureBackoff), true
	}
	return LinkageImage{}, nil, false
}
