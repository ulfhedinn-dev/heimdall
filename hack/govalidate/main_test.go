package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestFlatNameIsSingleSafeComponent(t *testing.T) {
	for _, in := range []string{"..", "../../etc/passwd", "img/../../x", "/abs/path", `a\..\b`, "", ".", "a/b/c", "x\x00y"} {
		got := flatName(in)
		if got == "" || got == "." || got == ".." || strings.ContainsAny(got, `/\`) || strings.HasPrefix(got, ".") {
			t.Errorf("flatName(%q) = %q, unsafe", in, got)
		}
	}
	if got := flatName("grafana/loki:3.6.11/usr/bin/loki"); got != "grafana_loki_3.6.11_usr_bin_loki" {
		t.Errorf("got %q", got)
	}
}

// TestExtractPathStaysInDir tests the function both -extract call sites use.
func TestExtractPathStaysInDir(t *testing.T) {
	const dir = "/out"
	seen := map[string]string{}
	for _, entry := range []string{"../x", "/abs", `a\..\b`, "..", "", "x\x00y", "usr/bin/tool", strings.Repeat("a/", 300), "ünï/cödé", "a/b", "a_b"} {
		for _, prefix := range []string{"", "UNREADABLE_"} {
			got := extractPath(dir, prefix, "img:1", entry)
			if filepath.Dir(got) != dir {
				t.Errorf("extractPath(%q, %q) = %q, not a direct child of %s", prefix, entry, got, dir)
			}
			base := filepath.Base(got)
			if base == "." || base == ".." || strings.ContainsAny(base, `/\`) || len(base) > 160 {
				t.Errorf("extractPath(%q, %q) = %q, unsafe name", prefix, entry, got)
			}
			if other, dup := seen[got]; dup {
				t.Errorf("collision: %q and %q both map to %q", other, entry, got)
			}
			seen[got] = prefix + entry
		}
	}
}
