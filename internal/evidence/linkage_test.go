package evidence

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

func elfLib(p, soname string, needed ...string) LinkageFile {
	return LinkageFile{Path: p, Soname: soname, Needed: needed}
}

func elfExe(p string, needed ...string) LinkageFile {
	return LinkageFile{Path: p, Executable: true, Needed: needed}
}

func verdictOf(v linkageVerdict) string {
	switch {
	case len(v.affected) > 0:
		return "affected"
	case len(v.unknown) > 0:
		return "unknown"
	}
	return "clean"
}

func TestEvalLinkageFeature(t *testing.T) {
	libssl := elfLib("/usr/lib/libssl.so.3", "libssl.so.3", "libcrypto.so.3")
	libssl.Mentions = []string{"libssl.so", "SSL_new_stream"} // the library names itself
	curl := elfExe("/usr/bin/curl", "libssl.so.3", "libc.so.6")
	for _, tc := range []struct {
		name  string
		files []LinkageFile
		mod   func(*LinkageImage)
		want  string
		text  string
	}{
		{"library loaded, no QUIC import", []LinkageFile{libssl, curl}, nil, "clean", ""},
		{"exact QUIC import", []LinkageFile{libssl, func() LinkageFile { f := curl; f.Imports = []string{"SSL_new_stream"}; return f }()}, nil, "affected", "imports SSL_new_stream"},
		{"prefix QUIC import", []LinkageFile{libssl, func() LinkageFile { f := curl; f.Imports = []string{"OSSL_QUIC_client_method"}; return f }()}, nil, "affected", "OSSL_QUIC_client_method"},
		{"dlopen by name", []LinkageFile{libssl, func() LinkageFile { f := curl; f.Mentions = []string{"libssl.so"}; return f }()}, nil, "unknown", "dlopen"},
		{"dlsym by name", []LinkageFile{libssl, func() LinkageFile { f := curl; f.Mentions = []string{"SSL_new_stream"}; return f }()}, nil, "unknown", "SSL_new_stream"},
		{"script names the library", []LinkageFile{libssl, curl}, func(i *LinkageImage) {
			i.Scripts = []LinkageScript{{Path: "/app/run.py", Mentions: []string{"libssl.so"}}}
		}, "unknown", "/app/run.py"},
		{"image config names it", []LinkageFile{libssl, curl}, func(i *LinkageImage) { i.ConfigMentions = []string{"libssl.so"} }, "unknown", "image config"},
		{"no library in the image", []LinkageFile{curl}, nil, "unknown", "was found"},
		{"unreadable ELF file", []LinkageFile{libssl, curl}, func(i *LinkageImage) { i.Unreadable = []string{"/x: packed"} }, "unknown", "packed"},
		{"size limit gap", []LinkageFile{libssl, curl}, func(i *LinkageImage) { i.Gaps = []string{"/big not read"} }, "unknown", "/big"},
		{"python with a binding that links it", []LinkageFile{libssl, curl, elfExe("/usr/bin/python3.12"),
			elfLib("/usr/lib/python3.12/lib-dynload/_ssl.cpython-312.so", "", "libssl.so.3")}, nil, "unknown", "scripting runtime"},
		{"python without bindings to it", []LinkageFile{libssl, curl, elfExe("/usr/bin/python3.12")}, nil, "clean", ""},
		{"script interpreter node with a binding", []LinkageFile{libssl, curl, elfLib("/usr/lib/node_modules/x/build/x.node", "", "libssl.so.3")}, func(i *LinkageImage) { i.Interpreters = []string{"node"} }, "unknown", "scripting runtime"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := LinkageImage{Files: tc.files}
			if tc.mod != nil {
				tc.mod(&img)
			}
			v := evalLinkage(&opensslQUIC, img)
			if got := verdictOf(v); got != tc.want {
				t.Fatalf("verdict = %s (%+v), want %s", got, v, tc.want)
			}
			if all := strings.Join(append(v.affected, v.unknown...), "\n"); !strings.Contains(all, tc.text) {
				t.Errorf("evidence %q lacks %q", all, tc.text)
			}
		})
	}
}

func TestEvalLinkageWholeLibrary(t *testing.T) {
	ldb := elfLib("/usr/lib64/libldb.so.2", "libldb.so.2", "libtevent.so.0")
	smblib := elfLib("/usr/lib64/libsmbclient.so.0", "libsmbclient.so.0", "libldb.so.2")
	for _, tc := range []struct {
		name  string
		files []LinkageFile
		want  string
		text  string
	}{
		{"nothing links it", []LinkageFile{ldb, smblib, elfExe("/usr/bin/app", "libc.so.6")}, "clean", ""},
		{"executable links it directly", []LinkageFile{ldb, elfExe("/usr/bin/ldbsearch", "libldb.so.2")}, "affected", "/usr/bin/ldbsearch -> /usr/lib64/libldb.so.2"},
		{"executable links it through another library", []LinkageFile{ldb, smblib, elfExe("/usr/bin/smbclient", "libsmbclient.so.0")}, "affected", "/usr/bin/smbclient -> /usr/lib64/libsmbclient.so.0 -> /usr/lib64/libldb.so.2"},
		{"a library nothing links, that links it, may be a plugin", []LinkageFile{ldb, smblib, elfLib("/usr/lib/libother.so.1", "libother.so.1", "libsmbclient.so.0")}, "unknown", "libother.so.1 links the library"},
		{"a library that is not provided is not a path", []LinkageFile{ldb, elfExe("/usr/bin/app", "libmissing.so.1")}, "clean", ""},
		{"a package program named by a binary", []LinkageFile{ldb, func() LinkageFile { f := elfExe("/usr/bin/app"); f.Mentions = []string{"smbclient"}; return f }()}, "unknown", "smbclient"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := evalLinkage(&sambaLibs, LinkageImage{Files: tc.files})
			if got := verdictOf(v); got != tc.want {
				t.Fatalf("verdict = %s (%+v), want %s", got, v, tc.want)
			}
			if all := strings.Join(append(v.affected, v.unknown...), "\n"); !strings.Contains(all, tc.text) {
				t.Errorf("evidence %q lacks %q", all, tc.text)
			}
		})
	}
}

func TestEvalLinkagePluginsAndResolution(t *testing.T) {
	ldb := elfLib("/usr/lib64/libldb.so.2", "libldb.so.2")
	apache := elfExe("/usr/sbin/apache2", "libc.so.6")
	plugin := elfLib("/usr/lib/apache2/modules/mod_x.so", "", "libldb.so.2")
	// A module nobody links but that links the library: loaded by name.
	v := evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, apache, plugin}})
	if verdictOf(v) != "unknown" || !strings.Contains(strings.Join(v.unknown, "\n"), "mod_x.so") {
		t.Errorf("plugin: %+v", v)
	}
	// The same module reached through the executable is Affected, not an orphan.
	apache.Needed = []string{"mod_x.so"}
	if got := verdictOf(evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, apache, plugin}})); got != "affected" {
		t.Errorf("linked module: %s", got)
	}
	// A library that links the library through a chain of libraries that
	// nothing links is an orphan too.
	mid := elfLib("/usr/lib64/libmid.so.1", "libmid.so.1", "libldb.so.2")
	top := elfLib("/usr/lib64/libtop.so.1", "libtop.so.1", "libmid.so.1")
	v = evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), mid, top}})
	if verdictOf(v) != "unknown" || !strings.Contains(strings.Join(v.unknown, "\n"), "libmid") || !strings.Contains(strings.Join(v.unknown, "\n"), "libtop") {
		t.Errorf("chain of libraries: %+v", v)
	}
	// Two plugins that link each other, and the library, are both orphans.
	p1 := elfLib("/usr/lib/m/p1.so", "", "libldb.so.2", "p2.so")
	p2 := elfLib("/usr/lib/m/p2.so", "", "p1.so")
	v = evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), p1, p2}})
	if verdictOf(v) != "unknown" || !strings.Contains(strings.Join(v.unknown, "\n"), "p1.so") {
		t.Errorf("cycle of plugins: %+v", v)
	}
	// NEEDED by path and by an unversioned name resolve.
	exe := elfExe("/bin/app", "/usr/lib64/libmid.so")
	if got := verdictOf(evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, mid, exe}})); got != "affected" {
		t.Errorf("NEEDED by path or unversioned name: %s", got)
	}
}

func TestEvalLinkageFFI(t *testing.T) {
	libz := elfLib("/lib/libz.so.1", "libz.so.1")
	app := elfExe("/usr/bin/tool", "libz.so.1")
	img := LinkageImage{Files: []LinkageFile{libz, app}}
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "clean" {
		t.Fatalf("baseline: %s", got)
	}
	img.FFICount, img.FFIFiles = 2, []string{"/app/a.py"}
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "clean" {
		t.Errorf("FFI markers without a runtime: %s", got)
	}
	img.Files = append(img.Files, elfExe("/usr/bin/python3"))
	v := evalLinkage(&zlibGz, img)
	if verdictOf(v) != "unknown" || !strings.Contains(strings.Join(v.unknown, "\n"), "FFI") {
		t.Errorf("runtime and FFI markers: %+v", v)
	}
}

func TestEvalLinkageStaticMusl(t *testing.T) {
	musl := elfLib("/lib/ld-musl-aarch64.so.1", "libc.musl-aarch64.so.1")
	app := elfExe("/bin/app", "libc.musl-aarch64.so.1")
	static := LinkageFile{Path: "/bin/tool", Executable: true, Static: true}
	if got := verdictOf(evalLinkage(&muslRegcomp, LinkageImage{Files: []LinkageFile{musl, app}})); got != "clean" {
		t.Errorf("dynamic only: %s", got)
	}
	if got := verdictOf(evalLinkage(&muslRegcomp, LinkageImage{Files: []LinkageFile{musl, app, static}})); got != "unknown" {
		t.Errorf("with a static executable: %s", got)
	}
	busybox := elfExe("/bin/busybox", "libc.musl-aarch64.so.1")
	busybox.Imports = []string{"regcomp"}
	if got := verdictOf(evalLinkage(&muslRegcomp, LinkageImage{Files: []LinkageFile{musl, busybox}})); got != "affected" {
		t.Errorf("busybox importing regcomp: %s", got)
	}
	// The same static executable does not matter for a rule that does not ask for it.
	if got := verdictOf(evalLinkage(&zlibGz, LinkageImage{Files: []LinkageFile{elfLib("/lib/libz.so.1", "libz.so.1"), static}})); got != "clean" {
		t.Errorf("zlib with a static executable: %s", got)
	}
}

func TestLinkageQuery(t *testing.T) {
	q := linkageQuery([]*LinkageRule{&opensslQUIC, &sambaLibs})
	if !contains(q.FFI, "find_library") {
		t.Errorf("ffi = %v", q.FFI)
	}
	for _, want := range []string{"libssl.so", "OSSL_QUIC_", "SSL_new_stream", "smbclient", "libldb"} {
		if !contains(q.Terms, want) {
			t.Errorf("terms lack %q", want)
		}
	}
	if !contains(q.Symbols, "OSSL_QUIC_*") || contains(q.Symbols, "smbclient") {
		t.Errorf("symbols = %v", q.Symbols)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

type fakeLinkage struct {
	img   LinkageImage
	err   error
	calls int
	q     LinkageQuery
}

func (f *fakeLinkage) InspectLinkage(_ context.Context, _, _ string, _ authn.Authenticator, _ v1.Platform, q LinkageQuery, _ LinkageLimits) (LinkageImage, error) {
	f.calls++
	f.q = q
	return f.img, f.err
}

func linkageEngine(t *testing.T, mode Mode, src *fakeLinkage, rules []LinkageRule, pod func(*corev1.Pod), nodes ...client.Object) *Engine {
	t.Helper()
	c := newFakeClient(t, append(append(cleanConfigMaps(), appPod(pod)), nodes...)...)
	return &Engine{Mode: mode, LinkageRules: rules, LinkageImages: src, Pods: &PodInspector{Pods: c, Objects: c},
		ScanPlatform: v1.Platform{OS: "linux", Architecture: "arm64"}, Clock: func() time.Time { return time.Unix(0, 0) }}
}

func onNode(p *corev1.Pod) { p.Spec.NodeName = "n1" }

func TestLinkageEngineVerdicts(t *testing.T) {
	cleanImg := LinkageImage{Files: []LinkageFile{elfLib("/usr/lib/libssl.so.3", "libssl.so.3"), elfExe("/usr/bin/curl", "libssl.so.3")}}
	arm := node("n1", "linux", "arm64")
	finding := scanner.Finding{VulnID: "CVE-2026-124709", PackageName: "libssl3"}

	t.Run("clean image is NotAffected but an unverified entry is not applied", func(t *testing.T) {
		src := &fakeLinkage{img: cleanImg}
		e := linkageEngine(t, ModeAuto, src, DefaultLinkageRules(), onNode, arm)
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		a := rep.Findings[0].Assessment
		if a == nil || a.Status != scanner.AssessmentNotAffected || a.Applied {
			t.Fatalf("assessment = %+v", a)
		}
		if ev := strings.Join(a.Evidence, "\n"); !strings.Contains(ev, "not yet verified") || !strings.Contains(ev, "not covered:") {
			t.Errorf("evidence = %s", ev)
		}
	})
	t.Run("a verified entry is applied in auto mode", func(t *testing.T) {
		r := opensslQUIC
		r.Verified = true
		e := linkageEngine(t, ModeAuto, &fakeLinkage{img: cleanImg}, []LinkageRule{r}, onNode, arm)
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		if a := rep.Findings[0].Assessment; a == nil || a.Status != scanner.AssessmentNotAffected || !a.Applied {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("suggest mode does not apply", func(t *testing.T) {
		r := opensslQUIC
		r.Verified = true
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{img: cleanImg}, []LinkageRule{r}, onNode, arm)
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		if a := rep.Findings[0].Assessment; a == nil || a.Applied {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("a QUIC import is Affected", func(t *testing.T) {
		img := cleanImg
		img.Files = append([]LinkageFile{}, img.Files...)
		img.Files[1].Imports = []string{"SSL_new_stream"}
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{img: img}, DefaultLinkageRules(), onNode, arm)
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		if a := rep.Findings[0].Assessment; a == nil || a.Status != scanner.AssessmentAffected {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("a pod that starts a package program is Affected", func(t *testing.T) {
		img := LinkageImage{Files: []LinkageFile{elfLib("/usr/lib64/libldb.so.2", "libldb.so.2")}}
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{img: img}, DefaultLinkageRules(), func(p *corev1.Pod) {
			onNode(p)
			p.Spec.Containers[0].Command = []string{"sh", "-c", "smbclient //srv/share"}
		}, arm)
		rep := reportWith(scanner.Finding{VulnID: "SUSE-SU-2026:6029-1", PackageName: "samba-client-libs"})
		e.Assess(context.Background(), testInv(), rep, nil)
		a := rep.Findings[0].Assessment
		if a == nil || a.Status != scanner.AssessmentAffected || !strings.Contains(strings.Join(a.Evidence, "\n"), `"smbclient"`) {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("a pod that names the library is Unknown", func(t *testing.T) {
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{img: cleanImg}, DefaultLinkageRules(), func(p *corev1.Pod) {
			onNode(p)
			p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: "LD_PRELOAD", Value: "/opt/libssl.so.3"})
		}, arm)
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		a := rep.Findings[0].Assessment
		if a == nil || a.Status != scanner.AssessmentUnknown || !strings.Contains(strings.Join(a.Evidence, "\n"), "libssl.so") {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("a pod on another platform is Unknown", func(t *testing.T) {
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{img: cleanImg}, DefaultLinkageRules(), onNode, node("n1", "linux", "amd64"))
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		if a := rep.Findings[0].Assessment; a == nil || a.Status != scanner.AssessmentUnknown {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("no pod is Unknown", func(t *testing.T) {
		c := newFakeClient(t)
		e := &Engine{Mode: ModeSuggest, LinkageRules: DefaultLinkageRules(), LinkageImages: &fakeLinkage{img: cleanImg}, Pods: &PodInspector{Pods: c, Objects: c}, ScanPlatform: v1.Platform{OS: "linux", Architecture: "arm64"}}
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		if a := rep.Findings[0].Assessment; a == nil || a.Status != scanner.AssessmentUnknown || !strings.Contains(strings.Join(a.Evidence, " "), "no running pod") {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("an image error is Unknown", func(t *testing.T) {
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{err: errors.New("pull failed")}, DefaultLinkageRules(), onNode, arm)
		rep := reportWith(finding)
		e.Assess(context.Background(), testInv(), rep, nil)
		if a := rep.Findings[0].Assessment; a == nil || a.Status != scanner.AssessmentUnknown || !strings.Contains(strings.Join(a.Evidence, " "), "pull failed") {
			t.Fatalf("assessment = %+v", a)
		}
	})
	t.Run("one image read answers several findings and is cached", func(t *testing.T) {
		src := &fakeLinkage{img: cleanImg}
		e := linkageEngine(t, ModeSuggest, src, DefaultLinkageRules(), onNode, arm)
		rep := reportWith(finding, scanner.Finding{VulnID: "CVE-2026-107494", PackageName: "libssl3"}, scanner.Finding{VulnID: "CVE-2026-85091", PackageName: "zlib"}, scanner.Finding{VulnID: "CVE-1", PackageName: "libssl3"})
		e.Assess(context.Background(), testInv(), rep, nil)
		e.Assess(context.Background(), testInv(), rep, nil)
		if src.calls != 1 {
			t.Errorf("image reads = %d, want 1", src.calls)
		}
		if rep.Findings[3].Assessment != nil {
			t.Error("uncovered finding assessed")
		}
		if a := rep.Findings[2].Assessment; a == nil || a.Status != scanner.AssessmentUnknown { // no libz in this image
			t.Errorf("zlib = %+v", a)
		}
	})
	t.Run("another rule's verdict is kept unless this one finds a use", func(t *testing.T) {
		e := linkageEngine(t, ModeSuggest, &fakeLinkage{img: cleanImg}, DefaultLinkageRules(), onNode, arm)
		f := finding
		f.Assessment = &scanner.Assessment{Rule: "other", Status: scanner.AssessmentNotAffected}
		rep := reportWith(f)
		e.Assess(context.Background(), testInv(), rep, nil)
		if rep.Findings[0].Assessment.Rule != "other" {
			t.Errorf("verdict replaced: %+v", rep.Findings[0].Assessment)
		}
	})
}

func TestLinkageRulesAreConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range DefaultLinkageRules() {
		if seen[r.ID] || r.ID == "" || r.Version == 0 || r.Source == "" || r.Justification == "" || len(r.Libraries) == 0 || (len(r.Stems) == 0 && !r.StaticUnknown) {
			t.Errorf("rule %+v is incomplete or duplicated", r.ID)
		}
		seen[r.ID] = true
		// Every library has a stem that finds it as data.
		for _, l := range r.Libraries {
			if len(r.Stems) > 0 && !anyPrefix(r.Stems, l) {
				t.Errorf("%s: library %s has no stem", r.ID, l)
			}
		}
	}
}

func anyPrefix(stems []string, lib string) bool {
	for _, s := range stems {
		if strings.HasPrefix(lib, s) {
			return true
		}
	}
	return false
}

func TestShebangInterpreter(t *testing.T) {
	for in, want := range map[string]string{
		"#!/bin/sh\necho":                   "sh",
		"#!/usr/bin/env python3\nimport os": "python3",
		"#!/usr/bin/env -S node --flag\n":   "node",
		"#! /usr/bin/perl -w\n":             "perl",
		"#!/usr/bin/env\n":                  "",
		"#!\n":                              "",
	} {
		if got := shebangInterpreter([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func tarReaderOf(t *testing.T, files map[string]string) *tar.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return tar.NewReader(&buf)
}

func TestReadLinkageSkipsMetadataForNamesOnly(t *testing.T) {
	s := &RegistryImageSource{TempDir: t.TempDir()}
	q := LinkageQuery{Terms: []string{"libz.so", "gzread"}, FFI: []string{"ctypes"}}
	for _, p := range []string{"etc/ld.so.cache", "var/lib/dpkg/info/zlib1g:amd64.list", "var/lib/dpkg/status", "lib/apk/db/installed", "var/lib/rpm/Packages", "usr/share/doc/zlib/README", "usr/share/man/man3/gzread.3", "usr/include/zlib.h", "usr/lib/pkgconfig/zlib.pc"} {
		var res LinkageImage
		if err := s.readLinkage(context.Background(), tarReaderOf(t, map[string]string{p: "libz.so.1 gzread ctypes\n"}), q, LinkageLimits{MaxFileBytes: 1 << 20, MaxImageBytes: 1 << 30}, &res); err != nil {
			t.Fatal(err)
		}
		if len(res.Scripts) != 0 || res.MetadataFiles != 1 || res.FFICount != 1 {
			t.Errorf("%s: scripts=%v metadata=%d ffi=%d", p, res.Scripts, res.MetadataFiles, res.FFICount)
		}
	}
	// A file next to them is still searched.
	var res LinkageImage
	if err := s.readLinkage(context.Background(), tarReaderOf(t, map[string]string{"usr/share/app/run.sh": "libz.so.1", "usr/share/docs/x": "libz.so.1", "usr/include/../lib/x": "libz.so.1"}), q, LinkageLimits{MaxFileBytes: 1 << 20, MaxImageBytes: 1 << 30}, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Scripts) != 3 {
		t.Errorf("scripts = %v", res.Scripts)
	}
}

func TestReadLinkageHardLinkAlias(t *testing.T) {
	// The ELF content here is not parseable; the alias is only made for a file that was read.
	s := &RegistryImageSource{TempDir: t.TempDir()}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "usr/lib/libx.so.1", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644})
	_, _ = tw.Write([]byte("abc"))
	_ = tw.WriteHeader(&tar.Header{Name: "usr/lib/libx.so", Typeflag: tar.TypeLink, Linkname: "usr/lib/libx.so.1", Mode: 0o644})
	_ = tw.Close()
	var res LinkageImage
	if err := s.readLinkage(context.Background(), tar.NewReader(&buf), LinkageQuery{}, LinkageLimits{MaxFileBytes: 1 << 20, MaxImageBytes: 1 << 30}, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 0 || len(res.Gaps) != 0 {
		t.Errorf("files=%v gaps=%v", res.Files, res.Gaps)
	}
}

func TestReadLinkageFiles(t *testing.T) {
	s := &RegistryImageSource{TempDir: t.TempDir()}
	q := LinkageQuery{Terms: []string{"libssl.so", "smbclient", "smbd", "libz.so"}, Symbols: []string{"SSL_new_stream"}, FFI: []string{"ctypes", "find_library"}}
	var res LinkageImage
	bigJS := strings.Repeat("x", 3<<20) + " libz.so.1 "
	tr := tarReaderOf(t, map[string]string{
		"app/run.sh":          "#!/bin/sh\nexec smbclient //x\n",
		"app/start":           "#!/usr/bin/env python3\nprint(1)\n",
		"app/lib.py":          "import ctypes\nctypes.CDLL(ctypes.util.find_library('z'))\n",
		"app/notes.txt":       "libssl.so is mentioned in a text file\n",
		"app/bundle.js":       bigJS,
		"etc/supervisor.conf": "command=smbd -F\n",
		"app/mod.pyc":         "\x00\x01libz.so.1\x00",
		"opt/data":            "LIBSSL.SO in an extensionless file\n",
		"opt/clean.txt":       "nothing here\n",
		"usr/bin/broken":      "\x7fELF not really an elf file at all, just bytes",
		"usr/bin/tiny":        "ab",
	})
	if err := s.readLinkage(context.Background(), tr, q, LinkageLimits{MaxFileBytes: 1 << 20, MaxImageBytes: 1 << 30}, &res); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, sc := range res.Scripts {
		paths = append(paths, sc.Path+":"+strings.Join(sc.Mentions, ","))
	}
	got := strings.Join(sortedStrings(paths), " ")
	want := "/app/bundle.js:libz.so /app/lib.py: /app/mod.pyc:libz.so /app/notes.txt:libssl.so /app/run.sh:smbclient /etc/supervisor.conf:smbd /opt/data:libssl.so"
	// lib.py has FFI markers only, so it is not a mention.
	want = strings.Replace(want, "/app/lib.py: ", "", 1)
	if got != want {
		t.Errorf("scripts = %s\nwant     %s", got, want)
	}
	if res.FFICount != 1 || len(res.FFIFiles) != 1 || res.FFIFiles[0] != "/app/lib.py" {
		t.Errorf("ffi = %d %v", res.FFICount, res.FFIFiles)
	}
	if strings.Join(res.Interpreters, ",") != "python3,sh" {
		t.Errorf("interpreters = %v", res.Interpreters)
	}
	if len(res.Unreadable) != 1 || !strings.Contains(res.Unreadable[0], "/usr/bin/broken") {
		t.Errorf("unreadable = %v", res.Unreadable)
	}
	if len(res.Gaps) != 0 {
		t.Errorf("gaps = %v", res.Gaps)
	}
	if ents, _ := os.ReadDir(s.TempDir); len(ents) != 0 {
		t.Errorf("temp files left: %v", ents)
	}
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestReadLinkageImageLimit(t *testing.T) {
	s := &RegistryImageSource{TempDir: t.TempDir()}
	elf := "\x7fELF" + strings.Repeat("x", 100)
	var res LinkageImage
	tr := tarReaderOf(t, map[string]string{"usr/bin/a": elf, "usr/bin/b": elf})
	if err := s.readLinkage(context.Background(), tr, LinkageQuery{}, LinkageLimits{MaxFileBytes: 1 << 20, MaxImageBytes: 150}, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Gaps) == 0 || !strings.Contains(strings.Join(res.Gaps, " "), "image limit") {
		t.Errorf("gaps = %v", res.Gaps)
	}
}

func TestEvalLinkageBuildTools(t *testing.T) {
	libz := elfLib("/lib/libz.so.1", "libz.so.1")
	app := elfExe("/usr/bin/tool", "libz.so.1")
	img := LinkageImage{Files: []LinkageFile{libz, app}, MetadataFiles: 3}
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "clean" {
		t.Fatalf("no build tools: %s", got)
	}
	for _, tool := range []string{"/usr/bin/gcc", "/usr/bin/cc", "/usr/bin/x86_64-linux-gnu-gcc-12", "/usr/bin/make", "/usr/bin/pkg-config", "/usr/bin/clang"} {
		img.Files = []LinkageFile{libz, app, elfExe(tool)}
		v := evalLinkage(&zlibGz, img)
		if verdictOf(v) != "unknown" || !strings.Contains(strings.Join(v.unknown, "\n"), "build tools") {
			t.Errorf("%s: %+v", tool, v)
		}
	}
	// Without skipped metadata the tools do not matter.
	img.MetadataFiles = 0
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "clean" {
		t.Errorf("no metadata skipped: %s", got)
	}
	// An unrelated program with a similar name is not a build tool.
	img.MetadataFiles = 3
	img.Files = []LinkageFile{libz, app, elfExe("/usr/bin/ccache-stats"), elfExe("/usr/bin/makefs")}
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "clean" {
		t.Errorf("look-alikes: %s", got)
	}
}

func TestLinkageImageVerdict(t *testing.T) {
	libz := elfLib("/lib/libz.so.1", "libz.so.1")
	st, lines := LinkageImageVerdict(&zlibGz, LinkageImage{Files: []LinkageFile{libz, elfExe("/bin/a", "libz.so.1")}})
	if st != "NotAffected" || len(lines) == 0 {
		t.Errorf("%s %v", st, lines)
	}
	st, _ = LinkageImageVerdict(&zlibGz, LinkageImage{})
	if st != "Unknown" {
		t.Errorf("empty image: %s", st)
	}
}

func TestEvalLinkageOnlyOwnTerms(t *testing.T) {
	// Another rule's terms in the shared search results are not this rule's mentions.
	libz := elfLib("/lib/libz.so.1", "libz.so.1")
	app := elfExe("/usr/bin/tool", "libz.so.1")
	app.Mentions = []string{"libssl.so", "smbclient", "regcomp"}
	img := LinkageImage{Files: []LinkageFile{libz, app}, Scripts: []LinkageScript{{Path: "/x.sh", Mentions: []string{"libldb.so"}}}, ConfigMentions: []string{"smbclient"}}
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "clean" {
		t.Errorf("zlib: %s", got)
	}
	app.Mentions = []string{"libz.so"}
	img.Files = []LinkageFile{libz, app}
	if got := verdictOf(evalLinkage(&zlibGz, img)); got != "unknown" {
		t.Errorf("zlib with its own stem: %s", got)
	}
}

func TestEvalLinkageOwnDirsAndFamily(t *testing.T) {
	ldb := elfLib("/usr/lib64/libldb.so.2", "libldb.so.2")
	own := elfLib("/usr/lib64/ldb2/modules/ldb/asq.so", "", "libldb.so.2")
	other := elfLib("/opt/app/plugins/x.so", "", "libldb.so.2")
	if got := verdictOf(evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), own}})); got != "clean" {
		t.Errorf("plugin in the package's own directory: %s", got)
	}
	v := evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), own, other}})
	if verdictOf(v) != "unknown" || !strings.Contains(strings.Join(v.unknown, "\n"), "/opt/app/plugins/x.so") {
		t.Errorf("plugin elsewhere: %+v", v)
	}
	// A plugin named like a stem but outside system library directories is still an orphan.
	plug := elfLib("/opt/app/libcli-foo.so", "", "libldb.so.2")
	if got := verdictOf(evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), plug}})); got != "unknown" {
		t.Errorf("plugin named like a stem: %s", got)
	}
	// Files in the package's own directories name its programs in log strings.
	ownLog := elfLib("/usr/lib64/samba/libsmbd-base-samba4.so", "", "libldb.so.2")
	ownLog.Mentions = []string{"smbd", "nmbd"}
	if got := verdictOf(evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), ownLog}})); got != "clean" {
		t.Errorf("own directory mentions: %s", got)
	}
	// The package's own libraries (named like its stems) are not plugins.
	dce := elfLib("/usr/lib64/libdcerpc.so.0.0.1", "libdcerpc.so.0", "libldb.so.2")
	if got := verdictOf(evalLinkage(&sambaLibs, LinkageImage{Files: []LinkageFile{ldb, elfExe("/bin/app"), dce}})); got != "clean" {
		t.Errorf("the package's own library: %s", got)
	}
	// Another version of the library names itself.
	ssl3 := elfLib("/usr/lib/libssl.so.3", "libssl.so.3")
	ssl11 := elfLib("/usr/lib64/libssl.so.1.1", "libssl.so.1.1")
	ssl11.Mentions = []string{"libssl.so"}
	if got := verdictOf(evalLinkage(&opensslQUIC, LinkageImage{Files: []LinkageFile{ssl3, ssl11, elfExe("/bin/app", "libssl.so.3")}})); got != "clean" {
		t.Errorf("sibling version: %s", got)
	}
}

func TestReadLinkageStdlibSkippedButNotPackages(t *testing.T) {
	s := &RegistryImageSource{TempDir: t.TempDir()}
	q := LinkageQuery{Terms: []string{"libz.so"}, FFI: []string{"ctypes"}}
	read := func(p string) LinkageImage {
		var res LinkageImage
		if err := s.readLinkage(context.Background(), tarReaderOf(t, map[string]string{p: "ctypes libz.so.1"}), q, LinkageLimits{MaxFileBytes: 1 << 20, MaxImageBytes: 1 << 30}, &res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	for _, p := range []string{
		"usr/lib/python3.12/ctypes/util.py", "usr/local/lib/python3.11/os.py", "usr/lib64/python3.6/ctypes/__init__.py",
		"usr/share/perl/5.36.0/DynaLoader.pm", "usr/lib/x86_64-linux-gnu/perl/5.36/DynaLoader.pm", "usr/lib/perl5/5.26.1/DynaLoader.pm",
		"usr/share/perl5/core_perl/DynaLoader.pm", "usr/lib/ruby/3.1.0/fiddle.rb",
	} {
		if r := read(p); r.StdlibFiles != 1 || len(r.Scripts) != 0 || r.FFICount != 0 {
			t.Errorf("%s: %+v", p, r)
		}
	}
	for _, p := range []string{
		"usr/lib/python3.12/site-packages/app/x.py", "usr/lib/python3/dist-packages/app/x.py", "usr/lib/python3/myapp/run.py",
		"usr/lib/python3-app/x.py", "usr/lib/python3.12/app.py/../../python3.12-extra/x.py", "usr/lib/python3.12/dist-packages-not/x.py",
		"usr/lib/ruby/gems/3.1.0/gems/ffi/x.rb", "usr/lib/ruby/vendor_ruby/x.rb", "usr/lib/perl5/vendor_perl/Foo.pm",
		"usr/share/perl5/Net/SSLeay.pm", "usr/lib/x86_64-linux-gnu/perl5/5.36/FFI/Platypus.pm", "usr/lib/x86_64-linux-gnu/perl-base/x.pm",
		"app/run.py", "usr/lib/python3.12/lib-dynload/x.py",
	} {
		if r := read(p); r.StdlibFiles != 0 || len(r.Scripts) != 1 || r.FFICount != 1 {
			t.Errorf("%s: %+v", p, r)
		}
	}
}

func TestSameFamilyNeedsAnExactStemOrASystemLibDir(t *testing.T) {
	for p, want := range map[string]bool{
		"/usr/lib64/libdcerpc.so.0.0.1":         true, // the package's own library in a system dir
		"/usr/lib/x86_64-linux-gnu/libndr.so.4": true,
		"/opt/app/libcli-foo.so":                false, // a plugin named like a stem, elsewhere
		"/usr/lib64/modules/libcli-foo.so":      false, // a subdirectory
		"/opt/app/libldb-plugin.so":             false,
	} {
		if got := sambaLibs.sameFamily(&LinkageFile{Path: p, Soname: "libldb.so.2"}); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	// A stem that names a shared object ("libssl.so") is exact: another version anywhere.
	if !opensslQUIC.sameFamily(&LinkageFile{Path: "/opt/openssl-1.1/lib/libssl.so.1.1"}) || opensslQUIC.sameFamily(&LinkageFile{Path: "/opt/app/libsslfoo.so", Soname: "libssl.so.3"}) {
		t.Error("libssl family")
	}
}
