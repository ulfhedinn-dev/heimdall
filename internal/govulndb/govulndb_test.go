package govulndb

import "testing"

func TestDefaultSnapshot(t *testing.T) {
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Entries) < 500 || s.Modified == "" {
		t.Fatalf("snapshot looks empty: %d entries, modified %q", len(s.Entries), s.Modified)
	}
	// CVE-2023-45288: HTTP/2 CONTINUATION flood, GO-2024-2687, stdlib net/http
	// (and x/net/http2 under another advisory).
	got := s.Lookup("CVE-2023-45288", "stdlib")
	if len(got) != 1 || got[0].ID != "GO-2024-2687" {
		t.Fatalf("Lookup stdlib = %+v", got)
	}
	var found bool
	for _, m := range got[0].Modules {
		for _, im := range m.Imports {
			if m.Name == "stdlib" && im.Path == "net/http" && len(im.Symbols) > 0 {
				found = true
			}
		}
	}
	if !found {
		t.Error("net/http symbols missing for stdlib")
	}
	if len(s.Lookup("CVE-2023-45288", "example.com/other")) != 0 {
		t.Error("lookup must match the module")
	}
	if !s.Known("CVE-2023-45288") || s.Known("CVE-0000-0000") {
		t.Error("Known wrong")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse([]byte("not gzip")); err == nil {
		t.Error("expected error")
	}
}
