package evidence

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

const (
	elf64 = "\x7fELF\x02\x01\x01"
	elf32 = "\x7fELF\x01\x01\x01"
)

type fakePlatforms struct {
	byPlatform map[string]PlatformImage // "os/arch"
	err        map[string]error
	calls      int
	libsAsked  [][]string
}

func (f *fakePlatforms) InspectPlatform(_ context.Context, _, _ string, _ authn.Authenticator, p v1.Platform, libs []string) (PlatformImage, error) {
	f.calls++
	f.libsAsked = append(f.libsAsked, libs)
	k := p.OS + "/" + p.Architecture
	if err := f.err[k]; err != nil {
		return PlatformImage{}, err
	}
	return f.byPlatform[k], nil
}

func node(name, os, arch string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OperatingSystem: os, Architecture: arch}}}
}

func podOn(name, nodeName string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name}, Spec: corev1.PodSpec{NodeName: nodeName, Containers: []corev1.Container{{Name: "c"}}}}
}

func invWithPods(names ...string) *heimdallv1alpha1.ImageInventory {
	inv := testInv()
	inv.Spec.Pods = nil
	for _, n := range names {
		inv.Spec.Pods = append(inv.Spec.Pods, heimdallv1alpha1.PodRef{Namespace: "web", Name: n, ContainerName: "c", ContainerKind: "container"})
	}
	return inv
}

var (
	arm64Linux = PlatformImage{OS: "linux", Arch: "arm64", Libs: []LibClass{{Path: "/lib/libcrypto.so.3", Bits: 64}, {Path: "/lib/libssl.so.3", Bits: 64}}}
	armhfLinux = PlatformImage{OS: "linux", Arch: "arm", Variant: "v7", Libs: []LibClass{{Path: "/lib/libcrypto.so.3", Bits: 32}}}
)

func TestPlatformRuleVerdicts(t *testing.T) {
	scan := v1.Platform{OS: "linux", Architecture: "arm64"}
	cases := []struct {
		name    string
		finding scanner.Finding
		objs    []client.Object
		pods    []string
		plats   *fakePlatforms
		mode    Mode
		status  scanner.AssessmentStatus
		applied bool
		evid    string // substring of the evidence
	}{
		{
			name:    "openssl, 64-bit image on arm64 nodes: not affected",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), node("pi-2", "linux", "arm64"), podOn("a", "pi-1"), podOn("b", "pi-2")},
			pods:    []string{"a", "b"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": arm64Linux}},
			mode:    ModeSuggest, status: scanner.AssessmentNotAffected, evid: "all 64-bit",
		},
		{
			name:    "auto mode retires",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libssl3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": arm64Linux}},
			mode:    ModeAuto, status: scanner.AssessmentNotAffected, applied: true,
		},
		{
			name:    "armhf image on arm64 node: affected",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": armhfLinux}},
			mode:    ModeAuto, status: scanner.AssessmentAffected, evid: "image architecture armv7 is 32-bit",
		},
		{
			name:    "64-bit image config but 32-bit library: affected",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats: &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "linux", Arch: "arm64", Libs: []LibClass{
				{Path: "/lib/libcrypto.so.3", Bits: 64}, {Path: "/lib32/libcrypto.so.3", Bits: 32}}}}},
			mode: ModeAuto, status: scanner.AssessmentAffected, evid: "/lib32/libcrypto.so.3 is 32-bit",
		},
		{
			name:    "32-bit node: affected",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-0", "linux", "arm"), podOn("a", "pi-0")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm": armhfLinux}},
			mode:    ModeAuto, status: scanner.AssessmentAffected,
		},
		{
			name:    "one 32-bit instance among 64-bit ones: affected",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), node("pi-0", "linux", "arm"), podOn("a", "pi-1"), podOn("b", "pi-0")},
			pods:    []string{"a", "b"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": arm64Linux, "linux/arm": armhfLinux}},
			mode:    ModeAuto, status: scanner.AssessmentAffected,
		},
		{
			name:    "no ELF library found: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "linux", Arch: "arm64"}}},
			mode:    ModeAuto, status: scanner.AssessmentUnknown, evid: "no libcrypto.so/libssl.so ELF file",
		},
		{
			name:    "unknown architecture: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "linux", Arch: "wasm", Libs: arm64Linux.Libs}}},
			mode:    ModeAuto, status: scanner.AssessmentUnknown,
		},
		{
			name:    "image for the node platform not available: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{err: map[string]error{"linux/arm64": errors.New("no child image for linux/arm64")}},
			mode:    ModeAuto, status: scanner.AssessmentUnknown, evid: "no child image",
		},
		{
			name:    "pods run a platform other than the scanned one: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("n1", "linux", "amd64"), podOn("a", "n1")},
			pods:    []string{"a"},
			plats: &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/amd64": {OS: "linux", Arch: "amd64", Libs: []LibClass{
				{Path: "/lib/libcrypto.so.3", Bits: 64}}}}},
			mode: ModeAuto, status: scanner.AssessmentUnknown, evid: "scanned on linux/arm64",
		},
		{
			name:    "node missing: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{podOn("a", "pi-9")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": arm64Linux}},
			mode:    ModeAuto, status: scanner.AssessmentUnknown, evid: "node pi-9",
		},
		{
			name:    "pod not scheduled: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{podOn("a", "")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{},
			mode:    ModeAuto, status: scanner.AssessmentUnknown, evid: "not scheduled",
		},
		{
			name:    "no pods: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			plats:   &fakePlatforms{},
			mode:    ModeAuto, status: scanner.AssessmentUnknown, evid: "no running pod",
		},
		{
			name:    "good node plus a missing one: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1"), podOn("b", "pi-9")},
			pods:    []string{"a", "b"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": arm64Linux}},
			mode:    ModeAuto, status: scanner.AssessmentUnknown,
		},
		{
			name:    "go net on linux: not affected",
			finding: scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "linux", Arch: "arm64"}}},
			mode:    ModeSuggest, status: scanner.AssessmentNotAffected, evid: "are linux",
		},
		{
			name:    "go net on a windows node: affected",
			finding: scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"},
			objs:    []client.Object{node("w1", "windows", "amd64"), podOn("a", "w1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"windows/amd64": {OS: "windows", Arch: "amd64"}}},
			mode:    ModeAuto, status: scanner.AssessmentAffected,
		},
		{
			name:    "go net, windows image on a linux node: affected",
			finding: scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "windows", Arch: "arm64"}}},
			mode:    ModeAuto, status: scanner.AssessmentAffected,
		},
		{
			name:    "go net, node and image OS differ: unknown",
			finding: scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"},
			objs:    []client.Object{node("pi-1", "linux", "arm64"), podOn("a", "pi-1")},
			pods:    []string{"a"},
			plats:   &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "freebsd", Arch: "arm64"}}},
			mode:    ModeAuto, status: scanner.AssessmentUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newFakeClient(t, tc.objs...)
			e := &Engine{
				Mode: tc.mode, PlatformRules: DefaultPlatformRules(), Platforms: tc.plats, ScanPlatform: scan,
				Pods:  &PodInspector{Pods: c, Objects: c},
				Clock: func() time.Time { return time.Unix(1, 0) },
			}
			rep := reportWith(tc.finding, scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "curl"})
			e.Assess(context.Background(), invWithPods(tc.pods...), rep, nil)
			a := rep.Findings[0].Assessment
			if a == nil || a.Status != tc.status || a.Applied != tc.applied {
				t.Fatalf("assessment = %+v", a)
			}
			if tc.evid != "" && !strings.Contains(strings.Join(a.Evidence, "\n"), tc.evid) {
				t.Fatalf("evidence %q lacks %q", a.Evidence, tc.evid)
			}
			if (a.Status == scanner.AssessmentNotAffected) != (a.Justification == "vulnerable_code_not_present") {
				t.Fatalf("justification = %q", a.Justification)
			}
			if rep.Findings[1].Assessment != nil {
				t.Fatal("uncovered package assessed")
			}
		})
	}
}

func TestPlatformRuleOnlyAsksForLibrariesWhenWordSizeMatters(t *testing.T) {
	c := newFakeClient(t, node("pi-1", "linux", "arm64"), podOn("a", "pi-1"))
	plats := &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": arm64Linux}}
	e := &Engine{Mode: ModeSuggest, PlatformRules: DefaultPlatformRules(), Platforms: plats, Pods: &PodInspector{Pods: c, Objects: c}}
	rep := reportWith(scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"}, scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libssl3"})
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	if len(plats.libsAsked) != 2 || len(plats.libsAsked[0]) == 0 || len(plats.libsAsked[1]) != 0 {
		t.Fatalf("libs asked = %v", plats.libsAsked)
	}
	// Cached per digest, platform and rule; a failure is not retried at once.
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	if plats.calls != 2 {
		t.Fatalf("calls = %d, want 2 (cached)", plats.calls)
	}
	bad := &fakePlatforms{err: map[string]error{"linux/arm64": errors.New("denied")}}
	e = &Engine{Mode: ModeSuggest, PlatformRules: DefaultPlatformRules(), Platforms: bad, Pods: &PodInspector{Pods: c, Objects: c}}
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	if bad.calls != 2 { // one per rule, the second scan hits the failure backoff
		t.Fatalf("failing calls = %d, want 2", bad.calls)
	}
}

func TestPlatformRuleUnknownScanPlatformAndNotCovered(t *testing.T) {
	c := newFakeClient(t, node("pi-1", "linux", "arm64"), podOn("a", "pi-1"))
	plats := &fakePlatforms{byPlatform: map[string]PlatformImage{"linux/arm64": {OS: "linux", Arch: "arm64"}}}
	f := scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"}
	e := &Engine{Mode: ModeSuggest, PlatformRules: DefaultPlatformRules(), Platforms: plats, Pods: &PodInspector{Pods: c, Objects: c}}
	rep := reportWith(f)
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	if a := rep.Findings[0].Assessment; a.Status != scanner.AssessmentUnknown {
		t.Fatalf("no scan platform: %+v", a)
	}
	e.ScanPlatform = v1.Platform{OS: "linux", Architecture: "arm64"}
	e.pcache = nil
	rep = reportWith(f)
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	a := rep.Findings[0].Assessment
	text := strings.Join(a.Evidence, "\n")
	if a.Status != scanner.AssessmentNotAffected || !strings.Contains(text, "Windows and shipped as files") || !strings.Contains(text, "snapshot:") {
		t.Fatalf("assessment = %+v", a)
	}
}

func TestPlatformRuleOffAndSources(t *testing.T) {
	for _, r := range DefaultPlatformRules() {
		if !strings.HasPrefix(r.Source, "https://") || r.Justification == "" || len(r.Packages) == 0 || (len(r.AffectedOS) == 0) == (r.AffectedWordBits == 0) {
			t.Fatalf("rule %s is incomplete: %+v", r.ID, r)
		}
	}
	e := &Engine{Mode: ModeOff, PlatformRules: DefaultPlatformRules()}
	rep := reportWith(scanner.Finding{VulnID: "CVE-2026-39836", PackageName: "stdlib"})
	e.Assess(context.Background(), invWithPods("a"), rep, nil)
	if rep.Findings[0].Assessment != nil {
		t.Fatal("assessed while off")
	}
}

type platformChild struct {
	platform v1.Platform
	img      v1.Image
}

// writeIndex pushes a multi-arch index and returns its tag and digest.
func writeIndex(t *testing.T, host string, children []platformChild) (string, string) {
	t.Helper()
	idx := mutate.IndexMediaType(empty.Index, "application/vnd.oci.image.index.v1+json")
	for _, c := range children {
		p := c.platform
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: c.img, Descriptor: v1.Descriptor{Platform: &p}})
	}
	tag, err := name.NewTag(host + "/acme/ssl:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(tag, idx); err != nil {
		t.Fatal(err)
	}
	d, _ := idx.Digest()
	return tag.String(), d.String()
}

func platformImageOf(t *testing.T, p v1.Platform, files map[string][]byte) v1.Image {
	t.Helper()
	img, err := mutate.ConfigFile(imageOf(t, layerOf(t, files)), &v1.ConfigFile{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant})
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestRegistryInspectPlatformResolvesIndexAndELFClass(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	arm64 := v1.Platform{OS: "linux", Architecture: "arm64"}
	armv7 := v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}
	amd64 := v1.Platform{OS: "linux", Architecture: "amd64"}
	ref, digest := writeIndex(t, u.Host, []platformChild{
		{arm64, platformImageOf(t, arm64, map[string][]byte{"lib/libcrypto.so.3": []byte(elf64), "lib/libssl.so.3": []byte(elf64), "lib/libcrypto.so": []byte("not elf"), "etc/other": []byte(elf32)})},
		{armv7, platformImageOf(t, armv7, map[string][]byte{"lib/libcrypto.so.3": []byte(elf32)})},
		{amd64, platformImageOf(t, amd64, map[string][]byte{"usr/lib/libcrypto.so.3": []byte(elf64)})},
	})
	src := &RegistryImageSource{Platform: arm64}
	libs := OpenSSL32Bit.Libraries

	got, err := src.InspectPlatform(context.Background(), ref, digest, nil, arm64, libs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Arch != "arm64" || got.OS != "linux" || len(got.Libs) != 2 || got.Libs[0].Bits != 64 || got.Libs[1].Bits != 64 || len(got.Gaps) != 1 || !strings.Contains(got.Gaps[0], "libcrypto.so is not") {
		t.Fatalf("arm64 = %+v", got)
	}
	got, err = src.InspectPlatform(context.Background(), ref, digest, nil, v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}, libs)
	if err != nil || got.Arch != "arm" || got.Variant != "v7" || len(got.Libs) != 1 || got.Libs[0].Bits != 32 {
		t.Fatalf("armv7 = %+v, %v", got, err)
	}
	// Without libraries the filesystem is not read.
	got, err = src.InspectPlatform(context.Background(), ref, digest, nil, amd64, nil)
	if err != nil || got.Arch != "amd64" || len(got.Libs) != 0 {
		t.Fatalf("amd64 = %+v, %v", got, err)
	}
	// A platform the index has no image for is an error, not another image.
	if _, err := src.InspectPlatform(context.Background(), ref, digest, nil, v1.Platform{OS: "linux", Architecture: "s390x"}, libs); err == nil {
		t.Fatal("missing platform: want error")
	}
}

func TestRegistryInspectPlatformSinglePlatformArmhfImage(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	armv7 := v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}
	img := platformImageOf(t, armv7, map[string][]byte{"lib/libcrypto.so.3": []byte(elf32)})
	tag, _ := name.NewTag(u.Host + "/acme/armhf:1")
	if err := remote.Write(tag, img); err != nil {
		t.Fatal(err)
	}
	d, _ := img.Digest()
	src := &RegistryImageSource{Platform: v1.Platform{OS: "linux", Architecture: "arm64"}}

	// End to end through the engine: the arm64 node pulls the armhf image.
	c := newFakeClient(t, node("pi-1", "linux", "arm64"), podOn("a", "pi-1"))
	e := &Engine{Mode: ModeAuto, PlatformRules: DefaultPlatformRules(), Platforms: src, ScanPlatform: src.Platform, Pods: &PodInspector{Pods: c, Objects: c}}
	inv := invWithPods("a")
	inv.Spec.ImageRef, inv.Spec.ImageDigest = tag.String(), d.String()
	rep := reportWith(scanner.Finding{VulnID: "CVE-2026-31789", PackageName: "libcrypto3"})
	e.Assess(context.Background(), inv, rep, nil)
	a := rep.Findings[0].Assessment
	if a == nil || a.Status != scanner.AssessmentAffected || a.Applied || rep.Findings[0].Retired() {
		t.Fatalf("assessment = %+v", a)
	}
}
