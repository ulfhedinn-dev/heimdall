package evidence

import (
	"context"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	corev1 "k8s.io/api/core/v1"
)

// alpineBase stands in for an Alpine image with busybox: the binary and the
// files that list every applet, none of which runs wget or httpd.
func alpineBase() map[string][]byte {
	return map[string][]byte{
		"bin/busybox":                   []byte("ELF ... wget httpd ash"),
		"usr/bin/ssl_client":            []byte("ELF ... wget"),
		"etc/busybox-paths.d/busybox":   []byte("usr/bin/wget\nusr/sbin/httpd\n"),
		"lib/apk/db/installed":          []byte("P:busybox\nT:Size optimized toolbox (wget, httpd)\n"),
		"usr/share/doc/busybox/README":  []byte("wget httpd"),
		"var/cache/apk/APKINDEX.tar.gz": []byte("D:busybox-extras: httpd, telnetd; wget"),
		"etc/os-release":                []byte("ID=alpine"),
		"usr/local/bin/controller":      []byte("ELF go binary"),
	}
}

func inspect(t *testing.T, r *Rule, img v1.Image) ImageResult {
	t.Helper()
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestBusyBoxRulesSkipBusyBoxOwnFiles(t *testing.T) {
	for _, r := range []*Rule{&BusyBoxWgetFTP, &BusyBoxHttpd} {
		res := inspect(t, r, imageOf(t, layerOf(t, alpineBase())))
		if len(res.Hits) != 0 || len(res.Gaps) != 0 {
			t.Errorf("%s: clean Alpine base has hits %+v gaps %v", r.ID, res.Hits, res.Gaps)
		}
		if res.Files != 2 { // os-release and the controller
			t.Errorf("%s: searched %d files", r.ID, res.Files)
		}
	}
}

func TestBusyBoxRulesFindUses(t *testing.T) {
	files := alpineBase()
	// A wrapper whose path merely contains "/bin/busybox" is searched.
	files["opt/app/bin/busybox-wrapper.sh"] = []byte("#!/bin/sh\nwget -c ftp://mirror/x.tar\n")
	files["etc/periodic/daily/serve"] = []byte("busybox httpd -f -p 8080\n")
	res := inspect(t, &BusyBoxWgetFTP, imageOf(t, layerOf(t, files)))
	if len(res.Hits) != 1 || res.Hits[0].Where != "/opt/app/bin/busybox-wrapper.sh" {
		t.Errorf("wget hits = %+v", res.Hits)
	}
	res = inspect(t, &BusyBoxHttpd, imageOf(t, layerOf(t, files)))
	if len(res.Hits) != 1 || res.Hits[0].Where != "/etc/periodic/daily/serve" {
		t.Errorf("httpd hits = %+v", res.Hits)
	}
}

func TestImageInspectionSearchesImageConfig(t *testing.T) {
	img := imageOf(t, layerOf(t, alpineBase()))
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.DeepCopy()
	cfg.Config.Entrypoint = []string{"/bin/sh", "-c"}
	cfg.Config.Cmd = []string{"httpd -f -h /srv"}
	cfg.Config.Env = []string{"JAVA_TOOL_OPTIONS=-DpreferQueryMode=simple"}
	cfg.Config.Healthcheck = &v1.HealthConfig{Test: []string{"CMD", "wget", "-q", "localhost"}}
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for r, where := range map[*Rule]string{&BusyBoxHttpd: "image config cmd", &BusyBoxWgetFTP: "image config healthcheck", &rule: "image config env"} {
		res := inspect(t, r, img)
		if len(res.Hits) != 1 || res.Hits[0].Where != where {
			t.Errorf("%s: hits = %+v, want one at %s", r.ID, res.Hits, where)
		}
		for _, h := range res.Hits {
			if strings.Contains(h.Where, "simple") || strings.Contains(h.Where, "/srv") {
				t.Errorf("value leaked into evidence: %q", h.Where)
			}
		}
	}
}

func TestPodInspectionSearchesProbesAndHooks(t *testing.T) {
	pod := appPod(func(p *corev1.Pod) {
		c := &p.Spec.Containers[0]
		c.LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"wget", "-q", "-O-", "localhost:8080/healthz"}}}}
		c.Lifecycle = &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "busybox httpd -p 9"}}}}
	})
	c := newFakeClient(t, append(cleanConfigMaps(), pod)...)
	for r, where := range map[*Rule]string{&BusyBoxWgetFTP: "pod web/api-1 container api livenessProbe", &BusyBoxHttpd: "pod web/api-1 container api preStop"} {
		res := (&PodInspector{Pods: c, Objects: c}).Inspect(context.Background(), podRefs, r)
		if len(res.Hits) != 1 || res.Hits[0].Where != where {
			t.Errorf("%s: hits = %+v, want one at %s", r.ID, res.Hits, where)
		}
	}
}

func TestBusyBoxRulesCoverTheScannedPackages(t *testing.T) {
	for _, c := range []struct {
		r        *Rule
		vuln     string
		packages []string
	}{
		{&BusyBoxWgetFTP, "CVE-2026-124747", []string{"busybox", "busybox-binsh", "ssl_client"}},
		{&BusyBoxHttpd, "CVE-2026-140044", []string{"busybox", "busybox-binsh", "ssl_client"}},
	} {
		for _, p := range c.packages {
			if !c.r.Covers(c.vuln, p) {
				t.Errorf("%s does not cover %s/%s", c.r.ID, c.vuln, p)
			}
		}
		if c.r.Covers(c.vuln, "musl") || c.r.Covers("CVE-2026-38754", "busybox") {
			t.Errorf("%s covers too much", c.r.ID)
		}
	}
	ids := map[string]bool{}
	for _, r := range DefaultRules() {
		if ids[r.ID] {
			t.Errorf("duplicate rule %s", r.ID)
		}
		ids[r.ID] = true
		if r.Source == "" || r.NotCovered == "" || r.Justification == "" {
			t.Errorf("%s lacks source, not-covered or justification", r.ID)
		}
	}
}

func TestWordMatcher(t *testing.T) {
	m := newWordMatcher([]string{"wget", "httpd"}, []string{"/etc/httpd/conf/mime.types"})
	for _, c := range []struct {
		in   string
		want string
	}{
		{"wget -c ftp://x", "wget"},
		{"#!/bin/sh\n/usr/bin/wget -q", "wget"},
		{"command: ['wget']", "wget"},
		{"busybox httpd -f", "httpd"},
		{"el_wgetc\x00wgetch\x00WGET\x00Wget", ""},
		{"delete failed: %wgetting metadata: %wget records", ""},
		{"lacks equal sign/etc/httpd/conf/mime.typesmime: unhandled", ""},
		{"/etc/httpd/conf/mime.types and lighttpd and httpd2", ""},
		{"/etc/httpd/conf/mime.types then httpd", "httpd"},
		{"wget", "wget"},
	} {
		if got := strings.Join(m.scanBytes([]byte(c.in)), ","); got != c.want {
			t.Errorf("%q: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestWordMatcherAcrossChunks(t *testing.T) {
	m := newWordMatcher([]string{"httpd"}, []string{"/etc/httpd/conf/mime.types"})
	ignore := "/etc/httpd/conf/mime.types"
	// Put the pattern, and the ignore phrase around it, at every offset
	// around the first chunk boundaries.
	for _, boundary := range []int{chunkSize, 2*chunkSize - 40} {
		for shift := -len(ignore) - 3; shift <= len(ignore)+3; shift++ {
			pad := strings.Repeat("x ", (boundary+shift)/2+1)[:boundary+shift]
			for _, c := range []struct {
				text string
				want int
			}{{" httpd ", 1}, {ignore, 0}, {"xhttpd", 0}, {" httpdx", 0}} {
				in := pad + c.text + strings.Repeat(" y", chunkSize/3)
				if got := len(m.scanBytes([]byte(in))); got != c.want {
					t.Fatalf("boundary %d shift %d %q: %d hits, want %d", boundary, shift, c.text, got, c.want)
				}
			}
		}
	}
}
