package evidence

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/ulfhedinn-dev/heimdall/internal/govulndb"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

type fakeGo struct {
	img   GoImage
	err   error
	calls int
}

func (f *fakeGo) InspectGoBinaries(context.Context, string, string, authn.Authenticator, v1.Platform, []GoQuery, GoLimits) (GoImage, error) {
	f.calls++
	return f.img, f.err
}

func testSnapshot() *govulndb.Snapshot {
	return &govulndb.Snapshot{Modified: "2026-12-16T00:00:00Z", Entries: []govulndb.Entry{
		{ID: "GO-1", CVEs: []string{"CVE-1"}, Modules: []govulndb.Module{{Name: "stdlib", Imports: []govulndb.Import{{Path: "net/mail", Symbols: []string{"ParseAddress"}}}}}},
		{ID: "GO-2", CVEs: []string{"CVE-2"}, Modules: []govulndb.Module{{Name: "stdlib"}}}, // no symbol data
	}}
}

func goBin(key string, r GoQueryResult) GoBinary {
	return GoBinary{Path: "/usr/bin/tool", Size: 5 << 20, GoVersion: "go1.25.3", Results: map[string]GoQueryResult{key: r}}
}

func TestGoSymbolVerdicts(t *testing.T) {
	scan := v1.Platform{OS: "linux", Architecture: "arm64"}
	key := "CVE-1|stdlib|1.25.3"
	cases := []struct {
		name    string
		cve     string
		img     GoImage
		err     error
		objs    func() []string // node platforms: nil means arm64
		mode    Mode
		status  scanner.AssessmentStatus
		applied bool
		evid    string
	}{
		{name: "carried, no symbol: not affected", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried, Checked: 1})}}, mode: ModeSuggest, status: scanner.AssessmentNotAffected, evid: "none of 1 symbols"},
		{name: "auto retires", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried, Checked: 1})}}, mode: ModeAuto, status: scanner.AssessmentNotAffected, applied: true},
		{name: "symbol linked: affected", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried, Hits: []string{"net/mail.ParseAddress"}})}}, mode: ModeAuto, status: scanner.AssessmentAffected, evid: "net/mail.ParseAddress"},
		{name: "one clean one linked: affected", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried}), {Path: "/b", Results: map[string]GoQueryResult{key: {State: Carried, Hits: []string{"x"}}}}}}, mode: ModeAuto, status: scanner.AssessmentAffected},
		{name: "no binary carries the version: unknown", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: NotCarried})}}, mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "no Go executable"},
		{name: "no Go binary at all: unknown", cve: "CVE-1", mode: ModeAuto, status: scanner.AssessmentUnknown},
		{name: "unreadable Go binary gap: unknown", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried})}, Gaps: []string{"/x is a Go executable that could not be read"}}, mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "could not be read"},
		{name: "obfuscated carried binary: unknown", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: CarryUnknown, Reason: "function names look obfuscated"})}}, mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "obfuscated"},
		{name: "image error: unknown", cve: "CVE-1", err: errors.New("denied"), mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "denied"},
		{name: "advisory without symbols: unknown", cve: "CVE-2", mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "lists no symbols"},
		{name: "node on another platform: unknown", cve: "CVE-1", img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried})}}, objs: func() []string { return []string{"amd64"} }, mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "scanned on linux/arm64"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arch := "arm64"
			if tc.objs != nil {
				arch = tc.objs()[0]
			}
			c := newFakeClient(t, node("pi-1", "linux", arch), podOn("a", "pi-1"))
			src := &fakeGo{img: tc.img, err: tc.err}
			e := &Engine{Mode: tc.mode, GoSymbols: &GoSymbolRule{ID: "go-symbols", Version: 1, Snapshot: testSnapshot(), Justification: "vulnerable_code_not_in_execute_path"}, GoBinaries: src, ScanPlatform: scan,
				Pods: &PodInspector{Pods: c, Objects: c}, Clock: func() time.Time { return time.Unix(1, 0) }}
			rep := reportWith(scanner.Finding{VulnID: tc.cve, PackageName: "stdlib", Version: "1.25.3"}, scanner.Finding{VulnID: "CVE-9", PackageName: "stdlib", Version: "1.25.3"})
			e.Assess(context.Background(), invWithPods("a"), rep, nil)
			a := rep.Findings[0].Assessment
			if a == nil {
				t.Fatal("no assessment")
			}
			if a.Status != tc.status || a.Applied != tc.applied {
				t.Fatalf("status = %s applied = %v, want %s %v; evidence %v", a.Status, a.Applied, tc.status, tc.applied, a.Evidence)
			}
			if tc.evid != "" && !strings.Contains(strings.Join(a.Evidence, "\n"), tc.evid) {
				t.Errorf("evidence lacks %q: %v", tc.evid, a.Evidence)
			}
			if rep.Findings[1].Assessment != nil {
				t.Error("a CVE the snapshot does not know must not be assessed")
			}
		})
	}
}

func TestGoSymbolImageIsCached(t *testing.T) {
	c := newFakeClient(t, node("pi-1", "linux", "arm64"), podOn("a", "pi-1"))
	key := "CVE-1|stdlib|1.25.3"
	src := &fakeGo{img: GoImage{Binaries: []GoBinary{goBin(key, GoQueryResult{State: Carried})}}}
	e := &Engine{Mode: ModeSuggest, GoSymbols: &GoSymbolRule{ID: "go-symbols", Version: 1, Snapshot: testSnapshot()}, GoBinaries: src, ScanPlatform: v1.Platform{OS: "linux", Architecture: "arm64"}, Pods: &PodInspector{Pods: c, Objects: c}}
	for i := 0; i < 3; i++ {
		e.Assess(context.Background(), invWithPods("a"), reportWith(scanner.Finding{VulnID: "CVE-1", PackageName: "stdlib", Version: "1.25.3"}), nil)
	}
	if src.calls != 1 {
		t.Fatalf("calls = %d, want 1", src.calls)
	}
	bad := &fakeGo{err: errors.New("boom")}
	e = &Engine{Mode: ModeSuggest, GoSymbols: &GoSymbolRule{ID: "go-symbols", Version: 1, Snapshot: testSnapshot()}, GoBinaries: bad, ScanPlatform: v1.Platform{OS: "linux", Architecture: "arm64"}, Pods: &PodInspector{Pods: c, Objects: c}}
	for i := 0; i < 3; i++ {
		e.Assess(context.Background(), invWithPods("a"), reportWith(scanner.Finding{VulnID: "CVE-1", PackageName: "stdlib", Version: "1.25.3"}), nil)
	}
	if bad.calls != 1 {
		t.Fatalf("failing calls = %d, want 1 (backoff)", bad.calls)
	}
}

// TestReadGoBinaries runs the image walk on a tar holding a real Go
// executable, a non-Go ELF, a script, and an executable over the size limit.
func TestReadGoBinaries(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	out := filepath.Join(t.TempDir(), "fx")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = "../gobin/testdata/fixture"
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	goBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, mode int64, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(data)
	}
	add("usr/bin/fx", 0o755, goBytes)
	add("usr/bin/c-tool", 0o755, append([]byte("\x7fELF"), bytes.Repeat([]byte{1}, 200)...))
	add("usr/bin/script", 0o755, []byte("#!/bin/sh\necho hi\n"+strings.Repeat("x", 100)))
	add("data/not-exec", 0o644, goBytes)
	add("usr/bin/huge", 0o755, append([]byte("\x7fELF"), bytes.Repeat([]byte{1}, 5000)...))
	_ = tw.Close()

	ver := strings.TrimPrefix(runtime.Version(), "go")
	queries := []GoQuery{
		{Key: "hit", Module: "stdlib", Version: ver, Imports: []govulndb.Import{{Path: "fmt", Symbols: []string{"Println"}}}},
		{Key: "miss", Module: "stdlib", Version: ver, Imports: []govulndb.Import{{Path: "net/mail", Symbols: []string{"ParseAddress"}}, {Path: "html/template"}}},
		{Key: "other", Module: "stdlib", Version: "0.0.1", Imports: []govulndb.Import{{Path: "fmt", Symbols: []string{"Println"}}}},
	}
	s := &RegistryImageSource{TempDir: t.TempDir()}
	img, err := s.readGoBinaries(context.Background(), tar.NewReader(&buf), queries, GoLimits{MaxBinaryBytes: 4000, MaxImageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	// fx is bigger than 4000 bytes too, so raise the limit for the Go binary run.
	if len(img.Binaries) != 0 || len(img.Gaps) < 2 {
		t.Fatalf("limit not applied: %+v", img)
	}
	buf2 := bytes.NewBuffer(nil)
	_ = buf2
	tr := rebuild(t, goBytes)
	img, err = s.readGoBinaries(context.Background(), tr, queries, GoLimits{MaxBinaryBytes: 1 << 30, MaxImageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Binaries) != 1 || img.Binaries[0].Path != "/usr/bin/fx" {
		t.Fatalf("binaries = %+v gaps = %v", img.Binaries, img.Gaps)
	}
	r := img.Binaries[0].Results
	if r["hit"].State != Carried || len(r["hit"].Hits) != 1 {
		t.Errorf("hit = %+v", r["hit"])
	}
	if r["miss"].State != Carried || len(r["miss"].Hits) != 0 || r["miss"].Checked != 2 {
		t.Errorf("miss = %+v", r["miss"])
	}
	if r["other"].State != NotCarried {
		t.Errorf("other = %+v", r["other"])
	}
	if len(img.Gaps) != 0 {
		t.Errorf("unexpected gaps %v (a C binary or script is not a gap)", img.Gaps)
	}
	if entries, _ := os.ReadDir(s.TempDir); len(entries) != 0 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func rebuild(t *testing.T, goBytes []byte) *tar.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct {
		name string
		mode int64
		data []byte
	}{
		{"usr/bin/fx", 0o755, goBytes},
		{"usr/bin/c-tool", 0o755, append([]byte("\x7fELF"), bytes.Repeat([]byte{1}, 200)...)},
		{"usr/bin/script", 0o755, []byte("#!/bin/sh\necho hi\n" + strings.Repeat("x", 100))},
		{"data/not-exec", 0o644, goBytes},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(f.data)
	}
	_ = tw.Close()
	return tar.NewReader(&buf)
}
