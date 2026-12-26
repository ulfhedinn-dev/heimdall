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
		if filepath.Join("/out", got) != "/out/"+got {
			t.Errorf("flatName(%q) = %q escapes the directory", in, got)
		}
	}
	if got := flatName("grafana/loki:3.6.11/usr/bin/loki"); got != "grafana_loki_3.6.11_usr_bin_loki" {
		t.Errorf("got %q", got)
	}
}
