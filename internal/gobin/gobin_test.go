package gobin

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// build compiles testdata/fixture with the given extra go build flags for
// linux/arm64 and returns the opened binary.
func build(t *testing.T, flags ...string) *os.File {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	out := filepath.Join(t.TempDir(), "fx")
	args := append([]string{"build"}, flags...)
	args = append(args, "-o", out, ".")
	cmd := exec.Command("go", args...)
	cmd.Dir = "testdata/fixture"
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0", "GOFLAGS=-mod=mod")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestReadSymbols(t *testing.T) {
	for name, flags := range map[string][]string{
		"default":  nil,
		"trimpath": {"-trimpath"},
		"stripped": {"-ldflags=-s -w"},
		"noinline": {"-gcflags=-l"},
	} {
		t.Run(name, func(t *testing.T) {
			info, err := Read(build(t, flags...))
			if err != nil {
				t.Fatal(err)
			}
			const p = "example.com/fixture/inl"
			for _, c := range []struct {
				sym  string
				want bool
				why  string
			}{
				{"Tiny", true, "inlined function with logic"},
				{"Server.Next", true, "method used as a method value"},
				{"Server.ViaIface", true, "inlined after devirtualisation"},
				{"Never", false, "unreferenced function is dead-code eliminated"},
				{"Server.Nex", false, "prefix of a name is not the name"},
			} {
				if got := info.Has(p, c.sym); got != c.want {
					t.Errorf("Has(%s) = %v, want %v (%s)", c.sym, got, c.want, c.why)
				}
			}
			// Generic instantiations whose type arguments mention other packages.
			if !info.Has("example.com/fixture/gen", "List.Push") || !info.Has("example.com/fixture/gen", "Map") {
				t.Error("generic instantiation with a cross-package type argument not found")
			}
			// The tagged instantiation must not hide List.Len/Push (checked above
			// for the cross-package shape); no name may have failed to parse.
			if _, bad := info.pkgs["example.com/fixture/gen"][unparsed]; bad {
				t.Error("a name in the fixture could not be parsed")
			}
			if !info.Plausible() {
				t.Error("Plausible() false for a normal build")
			}
			if !info.Has("main", "main") || !info.Has("runtime", "main") {
				t.Error("main.main / runtime.main missing")
			}
			if !info.HasPackage(p) || info.HasPackage("example.com/nothing") {
				t.Error("HasPackage wrong")
			}
			if info.GoVersion == "" || info.SymbolCount() == 0 {
				t.Errorf("empty info: %+v", info)
			}
		})
	}
}

func TestReadRejectsNonGo(t *testing.T) {
	f, err := os.Open("/bin/ls")
	if err != nil {
		t.Skip("no /bin/ls")
	}
	defer func() { _ = f.Close() }()
	if _, err := Read(f); err == nil {
		t.Error("expected an error for a non-Go file")
	}
}

func TestSplitName(t *testing.T) {
	for in, want := range map[string][3]string{
		"net/http.(*Server).Serve":                                    {"net/http", "Server.Serve", "ok"},
		"golang.org/x/net/idna.ToASCII":                               {"golang.org/x/net/idna", "ToASCII", "ok"},
		"gopkg.in/yaml%2ev3.Unmarshal":                                {"gopkg.in/yaml.v3", "Unmarshal", "ok"},
		"example.com/p.Map[go.shape.int]":                             {"example.com/p", "Map", "ok"},
		"example.com/p.(*List[go.shape.int]).Push":                    {"example.com/p", "List.Push", "ok"},
		"vendor/golang.org/x/net/idna.(*Profile).process":             {"vendor/golang.org/x/net/idna", "Profile.process", "ok"},
		`main.(*List[go.shape.struct { X int "json:\"a)b\"" }]).Push`: {"main", "List.Push", "ok"},
		`main.F[go.shape.struct { X int "json:\"a]b\"" }].func1`:      {"main", "F.func1", "ok"},
		`main.(*List[go.shape.struct { X int "json:\"(\"" }]).Push`:   {"main", "List.Push", "ok"},
		`main.(*List[go.shape.struct { X int "unterminated }]).Push`:  {"main", unparsed, "ok"},
		"main.(*List[go.shape.int).Push":                              {"main", unparsed, "ok"},
		"runtime":                                                     {"", "", ""},
	} {
		pkg, sym, ok := splitName(in)
		if (want[2] == "ok") != ok || pkg != want[0] || sym != want[1] {
			t.Errorf("splitName(%q) = %q, %q, %v; want %v", in, pkg, sym, ok, want)
		}
	}
}

func TestHasFailsClosedOnUnparsedNames(t *testing.T) {
	info := &Info{pkgs: map[string]map[string]struct{}{"p": {unparsed: {}}, "q": {"A": {}}}}
	if !info.Has("p", "Anything") {
		t.Error("package with an unparsed name must answer present")
	}
	if info.Has("q", "B") || !info.Has("q", "A") {
		t.Error("normal package behaviour changed")
	}
}

func TestGoBinaryWithoutBuildInfoIsUnreadableNotForeign(t *testing.T) {
	f := build(t)
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	magic := []byte("\xff Go buildinf:")
	i := bytes.Index(b, magic)
	if i < 0 {
		t.Fatal("build info magic not found in the fixture")
	}
	b[i] = 0 // damage the magic, as a tool hiding build info would
	path := filepath.Join(t.TempDir(), "hidden")
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	h, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	_, err = Read(h)
	if !errors.Is(err, ErrNotGo) || errors.Is(err, ErrNoBuildInfo) {
		t.Fatalf("err = %v, want ErrNotGo (unreadable Go), not ErrNoBuildInfo", err)
	}
}

func TestPackedOrBrokenELFIsUnreadableNotForeign(t *testing.T) {
	// A section-less ELF (what a packer leaves) must not be "not Go".
	hdr := make([]byte, 64)
	copy(hdr, "\x7fELF\x02\x01\x01")
	hdr[16], hdr[18] = 2, 0xb7 // ET_EXEC, EM_AARCH64
	hdr[52], hdr[54] = 64, 56  // ehsize, phentsize
	_, err := Read(bytes.NewReader(hdr))
	if !errors.Is(err, ErrNotGo) || errors.Is(err, ErrNoBuildInfo) {
		t.Fatalf("section-less ELF: err = %v, want ErrNotGo", err)
	}
}
