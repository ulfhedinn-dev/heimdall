package evidence

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/klauspost/compress/zstd"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

var rule = PgJDBCSimpleQueryMode

func TestMatcherFindsPatternsAcrossChunksCaseInsensitively(t *testing.T) {
	m := newMatcher(rule.Patterns, rule.UnknownPatterns)
	// Place the pattern across the chunk boundary, read one byte at a time.
	data := bytes.Repeat([]byte("x"), chunkSize-5)
	data = append(data, []byte("jdbc:postgresql://db/app?PreferQueryMode=simple")...)
	found, n, err := m.scan(iotest.OneByteReader(bytes.NewReader(data)))
	if err != nil || n != int64(len(data)) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(found) != 1 || found[0] != "preferquerymode" {
		t.Fatalf("found = %v", found)
	}
	if got := m.scanBytes([]byte("PGProperty.PREFER_QUERY_MODE")); len(got) != 1 || got[0] != "prefer_query_mode" {
		t.Fatalf("constant: %v", got)
	}
	if got := m.scanBytes([]byte("spring.config.import=configserver:http://cfg")); len(got) != 1 || got[0] != "configserver:" {
		t.Fatalf("unknown pattern: %v", got)
	}
	if got := m.scanBytes([]byte("jdbc:postgresql://db/app?sslmode=require")); len(got) != 0 {
		t.Fatalf("false match: %v", got)
	}
	if _, _, err := m.scan(iotest.ErrReader(errors.New("boom"))); err == nil {
		t.Fatal("read error not returned")
	}
}

// zipOf builds a zip archive from name -> content.
func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// layerOf builds an image layer from path -> content.
func layerOf(t *testing.T, files map[string][]byte) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for p, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: p, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func imageOf(t *testing.T, layers ...v1.Layer) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// pgjdbcJar stands in for the driver: it mentions its own setting.
func pgjdbcJar(t *testing.T) []byte {
	return zipOf(t, map[string][]byte{
		"org/postgresql/PGProperty.class":                             []byte("PREFER_QUERY_MODE preferQueryMode"),
		"META-INF/maven/org.postgresql/postgresql/pom.properties":     []byte("version=42.7.3"),
		"META-INF/maven/org.postgresql/postgresql/preferQueryMode.md": []byte("docs"),
	})
}

func TestImageInspectionCleanSpringBootApp(t *testing.T) {
	app := zipOf(t, map[string][]byte{
		"BOOT-INF/classes/com/acme/App.class":           []byte("jdbc:postgresql://"),
		"BOOT-INF/classes/application.properties":       []byte("spring.datasource.url=jdbc:postgresql://db/app"),
		"BOOT-INF/lib/postgresql-42.7.3.jar":            pgjdbcJar(t),
		"BOOT-INF/lib/acme-util.jar":                    zipOf(t, map[string][]byte{"com/acme/Util.class": []byte("nothing")}),
		"BOOT-INF/lib/shaded.jar":                       zipOf(t, map[string][]byte{"org/postgresql/core/QueryExecutor.class": []byte("preferQueryMode")}),
		"META-INF/maven/org.postgresql/postgresql/x.md": []byte("preferQueryMode"),
	})
	img := imageOf(t,
		layerOf(t, map[string][]byte{"etc/os-release": []byte("ID=debian")}),
		layerOf(t, map[string][]byte{"app/app.jar": app, "app/classes/org/postgresql/Driver.class": []byte("preferQueryMode")}),
	)
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 0 || len(res.UnknownHits) != 0 || len(res.Gaps) != 0 {
		t.Fatalf("res = %+v", res)
	}
	// Files: os-release and app.jar. Entries: App.class, application.properties,
	// the three nested jars and Util.class; the driver's classes and Maven
	// metadata are skipped.
	if res.Files != 2 || res.Entries != 6 {
		t.Fatalf("searched files=%d entries=%d", res.Files, res.Entries)
	}
}

func TestImageInspectionFindsReferences(t *testing.T) {
	nested := zipOf(t, map[string][]byte{"com/acme/Db.class": []byte("PGProperty PREFER_QUERY_MODE")})
	app := zipOf(t, map[string][]byte{"BOOT-INF/lib/acme-db.jar": nested, "BOOT-INF/lib/config-client.jar": zipOf(t, map[string][]byte{"C.class": []byte("configserver:")})})
	img := imageOf(t,
		layerOf(t, map[string][]byte{"app/app.jar": app}),
		layerOf(t, map[string][]byte{"config/application.yml": []byte("datasource:\n  hikari:\n    data-source-properties:\n      preferQueryMode: simple\n")}),
	)
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"/app/app.jar!/BOOT-INF/lib/acme-db.jar!/com/acme/Db.class": true,
		"/config/application.yml":                                   true,
	}
	if len(res.Hits) != 2 || !want[res.Hits[0].Where] || !want[res.Hits[1].Where] {
		t.Fatalf("hits = %+v", res.Hits)
	}
	if len(res.UnknownHits) != 1 || res.UnknownHits[0].Pattern != "configserver:" {
		t.Fatalf("unknown hits = %+v", res.UnknownHits)
	}
}

func TestImageInspectionHonoursWhiteoutsAndReportsGaps(t *testing.T) {
	img := imageOf(t,
		layerOf(t, map[string][]byte{"app/old.properties": []byte("preferQueryMode=simple"), "app/broken.jar": []byte("PK\x03\x04 not really a zip")}),
		layerOf(t, map[string][]byte{"app/.wh.old.properties": nil}),
	)
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 0 {
		t.Fatalf("deleted file searched: %+v", res.Hits)
	}
	if len(res.Gaps) != 1 || !strings.Contains(res.Gaps[0], "/app/broken.jar: unreadable archive") {
		t.Fatalf("gaps = %v", res.Gaps)
	}
}

func TestImageInspectionSpoolsLargeArchivesToDisk(t *testing.T) {
	big := bytes.Repeat([]byte{'x'}, inMemoryThreshold+1)
	app := zipOf(t, map[string][]byte{"blob.bin": big, "app.properties": []byte("preferQueryMode=simple")})
	// Stored (uncompressed) zip so the archive itself exceeds the threshold.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct {
		n string
		c []byte
	}{{"blob.bin", big}, {"nested.jar", app}} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.n, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(f.c)
	}
	_ = zw.Close()
	img := imageOf(t, layerOf(t, map[string][]byte{"app/app.jar": buf.Bytes()}))
	res, err := (&RegistryImageSource{TempDir: t.TempDir()}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Where != "/app/app.jar!/nested.jar!/app.properties" {
		t.Fatalf("hits = %+v gaps = %v", res.Hits, res.Gaps)
	}
}

func TestRegistryImageSourcePullsByDigest(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	img := imageOf(t, layerOf(t, map[string][]byte{"app/app.properties": []byte("preferQueryMode=simple")}))
	tag, err := name.NewTag(u.Host + "/acme/app:1.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img); err != nil {
		t.Fatal(err)
	}
	digest, _ := img.Digest()
	src := &RegistryImageSource{Platform: v1.Platform{OS: "linux", Architecture: "amd64"}}
	res, err := src.Inspect(context.Background(), tag.String(), digest.String(), authn.Anonymous, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Where != "/app/app.properties" {
		t.Fatalf("hits = %+v", res.Hits)
	}
	if _, err := src.Inspect(context.Background(), tag.String(), "sha256:"+strings.Repeat("0", 64), nil, &rule); err == nil {
		t.Fatal("missing digest: want error")
	}
}

func newFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func appPod(mutate func(*corev1.Pod)) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "api-1"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:    "api",
				Command: []string{"java", "-jar", "/app/app.jar"},
				Env: []corev1.EnvVar{
					{Name: "SPRING_PROFILES_ACTIVE", Value: "prod"},
					{Name: "DB_HOST", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "api-env"}, Key: "DB_HOST"}}},
				},
				VolumeMounts: []corev1.VolumeMount{{Name: "config", MountPath: "/config"}},
			}},
			Volumes: []corev1.Volume{{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "api-config"}}}}},
		},
	}
	if mutate != nil {
		mutate(pod)
	}
	return pod
}

func configMap(name string, data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name}, Data: data}
}

var podRefs = []heimdallv1alpha1.PodRef{
	{Namespace: "web", Name: "api-1", ContainerName: "api", ContainerKind: "container"},
	{Namespace: "web", Name: "api-1", ContainerName: "api", ContainerKind: "container"}, // duplicate
	{Namespace: "web", Name: "gone", ContainerName: "api", ContainerKind: "container"},
	{Namespace: "web", Name: "api-1", ContainerName: "debug", ContainerKind: "ephemeralContainer"},
}

func cleanConfigMaps() []client.Object {
	return []client.Object{
		configMap("api-env", map[string]string{"DB_HOST": "db"}),
		configMap("api-config", map[string]string{"application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db/app\n"}),
	}
}

func TestPodInspectionClean(t *testing.T) {
	c := newFakeClient(t, append(cleanConfigMaps(), appPod(nil))...)
	res := (&PodInspector{Pods: c, Objects: c}).Inspect(context.Background(), podRefs, &rule)
	if len(res.Hits) != 0 || len(res.UnknownHits) != 0 || len(res.Gaps) != 0 {
		t.Fatalf("res = %+v", res)
	}
	if len(res.Pods) != 1 || res.Pods[0] != "web/api-1/api" || res.ConfigMaps != 2 || len(res.Namespaces) != 1 {
		t.Fatalf("res = %+v", res)
	}
}

func TestPodInspectionFindsReferencesWithoutValues(t *testing.T) {
	objs := []client.Object{
		configMap("api-env", map[string]string{"DB_HOST": "db"}),
		configMap("api-config", map[string]string{"application.yml": "url: jdbc:postgresql://db/app?preferQueryMode=simple"}),
		appPod(func(p *corev1.Pod) {
			p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: "SPRING_DATASOURCE_HIKARI_DATA_SOURCE_PROPERTIES_PREFERQUERYMODE", Value: "simple"})
		}),
	}
	c := newFakeClient(t, objs...)
	res := (&PodInspector{Pods: c, Objects: c}).Inspect(context.Background(), podRefs, &rule)
	if len(res.Hits) != 2 {
		t.Fatalf("hits = %+v", res.Hits)
	}
	for _, h := range res.Hits {
		if strings.Contains(h.Where, "simple") || strings.Contains(h.Where, "jdbc:") {
			t.Fatalf("value leaked into evidence: %q", h.Where)
		}
	}
	if res.Hits[0].Where != "pod web/api-1 container api env SPRING_DATASOURCE_HIKARI_DATA_SOURCE_PROPERTIES_PREFERQUERYMODE" ||
		res.Hits[1].Where != "ConfigMap web/api-config key application.yml" {
		t.Fatalf("hits = %+v", res.Hits)
	}
}

func TestPodInspectionSecrets(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: "db"}, Data: map[string][]byte{"url": []byte("jdbc:postgresql://db/app?preferQueryMode=simple")}}
	withSecret := appPod(func(p *corev1.Pod) {
		p.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "db"}}}}
	})
	c := newFakeClient(t, append(cleanConfigMaps(), withSecret, secret)...)

	off := (&PodInspector{Pods: c, Objects: c}).Inspect(context.Background(), podRefs, &rule)
	if len(off.Hits) != 0 || len(off.Gaps) != 1 || off.Gaps[0] != "reads Secret web/db; Secret inspection is off" {
		t.Fatalf("secrets off: %+v", off)
	}
	on := (&PodInspector{Pods: c, Objects: c, ReadSecrets: true}).Inspect(context.Background(), podRefs, &rule)
	if len(on.Hits) != 1 || on.Hits[0].Where != "Secret web/db key url" || on.Secrets != 1 {
		t.Fatalf("secrets on: %+v", on)
	}
}

func TestPodInspectionGaps(t *testing.T) {
	optional := true
	pod := appPod(func(p *corev1.Pod) {
		p.Annotations = map[string]string{vaultInjectAnnotation: "true"}
		p.Spec.Volumes = append(p.Spec.Volumes,
			corev1.Volume{Name: "vault", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "secrets-store.csi.k8s.io"}}},
			corev1.Volume{Name: "extra", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
				{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "optional-cm"}, Optional: &optional}},
				{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "missing-cm"}}},
			}}}},
		)
		p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "vault"}, corev1.VolumeMount{Name: "extra"})
		p.Spec.Containers[0].Args = []string{"--spring.config.import=configserver:http://cfg"}
	})
	c := newFakeClient(t, append(cleanConfigMaps(), pod)...)
	res := (&PodInspector{Pods: c, Objects: c}).Inspect(context.Background(), podRefs, &rule)
	want := []string{
		"pod web/api-1 container api: Vault agent injects files at runtime",
		"pod web/api-1 container api: CSI (driver secrets-store.csi.k8s.io) volume vault not inspected",
		"ConfigMap web/missing-cm not found",
	}
	if strings.Join(res.Gaps, "\n") != strings.Join(want, "\n") {
		t.Fatalf("gaps = %q", res.Gaps)
	}
	if len(res.UnknownHits) != 1 || res.UnknownHits[0].Where != "pod web/api-1 container api args" {
		t.Fatalf("unknown hits = %+v", res.UnknownHits)
	}
}

type fakeImages struct {
	res   ImageResult
	err   error
	calls int
}

func (f *fakeImages) Inspect(context.Context, string, string, authn.Authenticator, *Rule) (ImageResult, error) {
	f.calls++
	return f.res, f.err
}

func reportWith(findings ...scanner.Finding) *scanner.Report {
	return &scanner.Report{Findings: findings}
}

func pgFinding() scanner.Finding {
	return scanner.Finding{VulnID: "CVE-2026-134842", PackageName: "org.postgresql:postgresql", Severity: scanner.SeverityHigh}
}

func testInv() *heimdallv1alpha1.ImageInventory {
	return &heimdallv1alpha1.ImageInventory{Spec: heimdallv1alpha1.ImageInventorySpec{ImageRef: "acme/api:1", ImageDigest: "sha256:" + strings.Repeat("a", 64), Pods: podRefs}}
}

// engineOpts are the Engine settings varied by TestEngineVerdicts.
type engineOpts struct {
	Mode           Mode
	AutoRules      map[string]bool
	AutoNamespaces map[string]bool
}

func TestEngineVerdicts(t *testing.T) {
	ctx := context.Background()
	clean := newFakeClient(t, append(cleanConfigMaps(), appPod(nil))...)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		images  *fakeImages
		pods    *PodInspector
		engine  engineOpts
		status  scanner.AssessmentStatus
		applied bool
		first   string
	}{
		{name: "clean, suggest", images: &fakeImages{res: ImageResult{Files: 3}}, engine: engineOpts{Mode: ModeSuggest},
			status: scanner.AssessmentNotAffected, first: "no reference to preferQueryMode=simple"},
		{name: "clean, auto", images: &fakeImages{}, engine: engineOpts{Mode: ModeAuto},
			status: scanner.AssessmentNotAffected, applied: true},
		{name: "clean, auto rule", images: &fakeImages{}, engine: engineOpts{Mode: ModeSuggest, AutoRules: map[string]bool{rule.ID: true}},
			status: scanner.AssessmentNotAffected, applied: true},
		{name: "clean, auto namespace", images: &fakeImages{}, engine: engineOpts{Mode: ModeSuggest, AutoNamespaces: map[string]bool{"web": true}},
			status: scanner.AssessmentNotAffected, applied: true},
		{name: "clean, other namespace", images: &fakeImages{}, engine: engineOpts{Mode: ModeSuggest, AutoNamespaces: map[string]bool{"batch": true}},
			status: scanner.AssessmentNotAffected},
		{name: "image hit", images: &fakeImages{res: ImageResult{Hits: []Hit{{Pattern: "preferquerymode", Where: "/app/x.yml"}}}}, engine: engineOpts{Mode: ModeAuto},
			status: scanner.AssessmentAffected, first: "preferQueryMode=simple not ruled out:"},
		{name: "image gap", images: &fakeImages{res: ImageResult{Gaps: []string{"too big"}}}, engine: engineOpts{Mode: ModeAuto},
			status: scanner.AssessmentUnknown, first: "could not rule out preferQueryMode=simple:"},
		{name: "image error", images: &fakeImages{err: errors.New("unauthorized")}, engine: engineOpts{Mode: ModeAuto},
			status: scanner.AssessmentUnknown},
		{name: "config server", images: &fakeImages{res: ImageResult{UnknownHits: []Hit{{Pattern: "configserver:", Where: "/app/a.jar"}}}}, engine: engineOpts{Mode: ModeAuto},
			status: scanner.AssessmentUnknown},
		{name: "no pods", images: &fakeImages{}, pods: &PodInspector{Pods: newFakeClient(t), Objects: newFakeClient(t)}, engine: engineOpts{Mode: ModeAuto},
			status: scanner.AssessmentUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{Mode: tc.engine.Mode, AutoRules: tc.engine.AutoRules, AutoNamespaces: tc.engine.AutoNamespaces}
			e.Rules = DefaultRules()
			e.Images = tc.images
			e.Pods = tc.pods
			if e.Pods == nil {
				e.Pods = &PodInspector{Pods: clean, Objects: clean}
			}
			e.Clock = func() time.Time { return now }
			rep := reportWith(pgFinding(), scanner.Finding{VulnID: "CVE-1", PackageName: "openssl"})
			e.Assess(ctx, testInv(), rep, nil)
			a := rep.Findings[0].Assessment
			if a == nil || a.Status != tc.status || a.Applied != tc.applied || a.Rule != rule.ID || a.RuleVersion != rule.Version || !a.AssessedAt.Equal(now) {
				t.Fatalf("assessment = %+v", a)
			}
			if tc.first != "" && a.Evidence[0] != tc.first && !strings.HasPrefix(a.Evidence[0], tc.first) {
				t.Fatalf("evidence = %q", a.Evidence)
			}
			if (a.Status == scanner.AssessmentNotAffected) != (a.Justification != "") {
				t.Fatalf("justification = %q", a.Justification)
			}
			if rep.Findings[1].Assessment != nil {
				t.Fatal("uncovered finding assessed")
			}
		})
	}
}

func TestEngineCachesImageResultsAndHonoursOff(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient(t, append(cleanConfigMaps(), appPod(nil))...)
	images := &fakeImages{}
	e := &Engine{Rules: DefaultRules(), Mode: ModeSuggest, Images: images, Pods: &PodInspector{Pods: c, Objects: c}}
	for i := 0; i < 3; i++ {
		e.Assess(ctx, testInv(), reportWith(pgFinding()), nil)
	}
	if images.calls != 1 {
		t.Fatalf("image searched %d times", images.calls)
	}
	// A failed search is retried only after the backoff.
	failing := &fakeImages{err: errors.New("timeout")}
	now := time.Now()
	e = &Engine{Rules: DefaultRules(), Mode: ModeSuggest, Images: failing, Pods: &PodInspector{Pods: c, Objects: c}, Clock: func() time.Time { return now }}
	e.Assess(ctx, testInv(), reportWith(pgFinding()), nil)
	rep := reportWith(pgFinding())
	e.Assess(ctx, testInv(), rep, nil)
	if failing.calls != 1 || rep.Findings[0].Assessment.Status != scanner.AssessmentUnknown || !strings.Contains(strings.Join(rep.Findings[0].Assessment.Evidence, " "), "search failed at") {
		t.Fatalf("calls=%d assessment=%+v", failing.calls, rep.Findings[0].Assessment)
	}
	now = now.Add(failureBackoff + time.Minute)
	e.Assess(ctx, testInv(), reportWith(pgFinding()), nil)
	if failing.calls != 2 {
		t.Fatalf("not retried after backoff: %d calls", failing.calls)
	}
	// Nothing covered: no image search at all.
	e.Assess(ctx, testInv(), reportWith(scanner.Finding{VulnID: "CVE-1"}), nil)
	if failing.calls != 2 {
		t.Fatal("searched an image without covered findings")
	}
	off := &Engine{Rules: DefaultRules(), Mode: ModeOff, Images: images}
	rep = reportWith(pgFinding())
	off.Assess(ctx, testInv(), rep, nil)
	if rep.Findings[0].Assessment != nil {
		t.Fatal("off mode assessed")
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{"off": ModeOff, "Suggest": ModeSuggest, "AUTO\n": ModeAuto} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseMode("yes"); err == nil {
		t.Error("ParseMode(yes): want error")
	}
}

func TestImageInspectionStopsAtSearchBudget(t *testing.T) {
	old := maxScannedBytes
	maxScannedBytes = 1000
	defer func() { maxScannedBytes = old }()
	// A highly compressible entry that expands past the budget, then a file
	// that is not searched at all.
	app := zipOf(t, map[string][]byte{"bomb.txt": bytes.Repeat([]byte("0"), 5000)})
	// The filesystem is walked from the top layer down.
	img := imageOf(t,
		layerOf(t, map[string][]byte{"zz/late.properties": []byte("preferQueryMode=simple")}),
		layerOf(t, map[string][]byte{"app/app.jar": app}),
	)
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 0 || len(res.Gaps) != 2 || !strings.Contains(res.Gaps[0], "bomb.txt: not fully searched") || !strings.Contains(res.Gaps[1], "late.properties: not searched") {
		t.Fatalf("gaps = %v", res.Gaps)
	}
}

func gzipOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(b)
	_ = gz.Close()
	return buf.Bytes()
}

func tarOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for p, c := range files {
		_ = tw.WriteHeader(&tar.Header{Name: p, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(c)
	}
	_ = tw.Close()
	return buf.Bytes()
}

func TestImageInspectionDetectsContainersByContent(t *testing.T) {
	jar := zipOf(t, map[string][]byte{"com/acme/Db.class": []byte("PREFER_QUERY_MODE")})
	// printf 'preferQueryMode=simple\n' | xz -c --check=crc32
	xzBytes := []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x1b, 0x17, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0xef, 0x92, 0xa2, 0x34, 0x01, 0x00, 0x16, 0x70, 0x72, 0x65, 0x66, 0x65, 0x72, 0x51, 0x75, 0x65, 0x72, 0x79, 0x4d, 0x6f,
		0x64, 0x65, 0x3d, 0x73, 0x69, 0x6d, 0x70, 0x6c, 0x65, 0x0a, 0x00, 0x00, 0x94, 0x7d, 0xef, 0xbe, 0x00, 0x01, 0x33, 0x17, 0xdc, 0x55, 0x3e, 0x57,
		0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a}
	zw, _ := zstd.NewWriter(nil)
	zstdBytes := zw.EncodeAll([]byte("preferQueryMode=simple"), nil)
	img := imageOf(t, layerOf(t, map[string][]byte{
		// A jar inside a tar inside gzip, named without any archive extension.
		"opt/bundle.tgz":   gzipOf(t, tarOf(t, map[string][]byte{"lib/db.jar": jar})),
		"opt/plugins.data": zipOf(t, map[string][]byte{"plugin.properties": []byte("preferQueryMode=simple")}),
		"opt/conf.zst":     zstdBytes,
		"opt/conf.xz":      xzBytes,
		"opt/notes.gz":     gzipOf(t, []byte("nothing to see")),
	}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range res.Hits {
		got[h.Where] = true
	}
	for _, want := range []string{
		"/opt/bundle.tgz!/!/lib/db.jar!/com/acme/Db.class",
		"/opt/plugins.data!/plugin.properties",
		"/opt/conf.zst!/",
		"/opt/conf.xz!/",
	} {
		if !got[want] {
			t.Errorf("missing hit %q; hits = %+v gaps = %v", want, res.Hits, res.Gaps)
		}
	}
	if len(res.Hits) != 4 || len(res.Gaps) != 0 {
		t.Fatalf("hits = %+v gaps = %v", res.Hits, res.Gaps)
	}
}

func TestImageInspectionSearchesDriverConfigResource(t *testing.T) {
	// pgjdbc reads org/postgresql/driverconfig.properties from the classpath:
	// only the driver's classes are excluded, not resources at that path.
	app := zipOf(t, map[string][]byte{
		"BOOT-INF/classes/org/postgresql/driverconfig.properties": []byte("preferQueryMode=simple"),
		"BOOT-INF/lib/postgresql-42.7.3.jar":                      pgjdbcJar(t),
	})
	img := imageOf(t, layerOf(t, map[string][]byte{"app/app.jar": app}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Where != "/app/app.jar!/BOOT-INF/classes/org/postgresql/driverconfig.properties" {
		t.Fatalf("hits = %+v", res.Hits)
	}
}

func TestImageInspectionDepthLimitAndTempDir(t *testing.T) {
	inner := []byte("preferQueryMode")
	for i := 0; i < maxDepth+1; i++ {
		inner = gzipOf(t, inner)
	}
	img := imageOf(t, layerOf(t, map[string][]byte{"deep.gz": inner}))
	dir := filepath.Join(t.TempDir(), "spool")
	src := &RegistryImageSource{TempDir: dir}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spool-leftover"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := src.ResetTempDir(); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("leftovers: %v", left)
	}
	res, err := src.inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 0 || len(res.Gaps) != 1 || !strings.Contains(res.Gaps[0], "nested deeper than") {
		t.Fatalf("hits = %+v gaps = %v", res.Hits, res.Gaps)
	}
}

func TestZipCentralDirSize(t *testing.T) {
	z := zipOf(t, map[string][]byte{"a.txt": []byte("a"), "b.txt": []byte("b")})
	cd, ok := zipCentralDirSize(bytes.NewReader(z), int64(len(z)))
	if !ok || cd == 0 || cd > uint64(len(z)) {
		t.Fatalf("cd = %d ok = %v", cd, ok)
	}
	if _, ok := zipCentralDirSize(bytes.NewReader([]byte("PK\x03\x04junk")), 10); ok {
		t.Fatal("junk: want !ok")
	}
}

func TestPodInspectionVolumesAndDownwardAPI(t *testing.T) {
	pod := appPod(func(p *corev1.Pod) {
		p.Annotations = map[string]string{"acme.io/jdbc": "jdbc:postgresql://db/app?preferQueryMode=simple"}
		p.Spec.Containers[0].Env = append(p.Spec.Containers[0].Env, corev1.EnvVar{Name: "JDBC_URL", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['acme.io/jdbc']"}}})
		p.Spec.Volumes = append(p.Spec.Volumes,
			corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}},
			corev1.Volume{Name: "shared", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			corev1.Volume{Name: "scratch", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		)
		p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts,
			corev1.VolumeMount{Name: "data"}, corev1.VolumeMount{Name: "shared"}, corev1.VolumeMount{Name: "scratch"})
		p.Spec.InitContainers = []corev1.Container{{Name: "fetch-config", VolumeMounts: []corev1.VolumeMount{{Name: "shared"}}}}
	})
	c := newFakeClient(t, append(cleanConfigMaps(), pod)...)
	res := (&PodInspector{Pods: c, Objects: c}).Inspect(context.Background(), podRefs, &rule)
	if len(res.Hits) != 1 || res.Hits[0].Where != "pod web/api-1 annotation acme.io/jdbc" {
		t.Fatalf("hits = %+v", res.Hits)
	}
	want := []string{
		"pod web/api-1 container api: persistentVolumeClaim volume data not inspected",
		"pod web/api-1 container api: emptyDir shared is shared with container fetch-config, which may write config at runtime",
	}
	if strings.Join(res.Gaps, "\n") != strings.Join(want, "\n") {
		t.Fatalf("gaps = %q", res.Gaps)
	}
}

// blockingImages holds the search slot until release is closed, whatever
// the timeout, and counts its calls.
type blockingImages struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func (b *blockingImages) Inspect(context.Context, string, string, authn.Authenticator, *Rule) (ImageResult, error) {
	b.calls.Add(1)
	b.once.Do(func() { close(b.started) })
	<-b.release
	return ImageResult{}, errors.New("released")
}

func TestEngineWaitForSearchSlotIsBounded(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient(t, append(cleanConfigMaps(), appPod(nil))...)
	blocker := &blockingImages{started: make(chan struct{}), release: make(chan struct{})}
	defer close(blocker.release)
	e := &Engine{Rules: DefaultRules(), Mode: ModeSuggest, Images: blocker, Pods: &PodInspector{Pods: c, Objects: c}, ImageTimeout: 200 * time.Millisecond}
	go e.Assess(ctx, testInv(), reportWith(pgFinding()), nil)
	<-blocker.started
	other := testInv()
	other.Spec.ImageDigest = "sha256:" + strings.Repeat("b", 64)
	rep := reportWith(pgFinding())
	start := time.Now()
	e.Assess(ctx, other, rep, nil)
	if time.Since(start) > 2*time.Second {
		t.Fatal("waited past the timeout")
	}
	a := rep.Findings[0].Assessment
	if n := blocker.calls.Load(); n != 1 {
		t.Fatalf("searched %d times while the slot was held", n)
	}
	if a.Status != scanner.AssessmentUnknown || !strings.Contains(strings.Join(a.Evidence, " "), "another image search is still running") {
		t.Fatalf("assessment = %+v", a)
	}
}

func TestImageInspectionExecutableJarWithLaunchScript(t *testing.T) {
	jar := zipOf(t, map[string][]byte{"BOOT-INF/classes/application.properties": []byte("spring.datasource.hikari.data-source-properties.preferQueryMode=simple")})
	script := []byte("#!/bin/bash\n# Spring Boot launch script\nJAVA_OPTS=-Xmx256m\nexec java -jar \"$0\"\n")
	scriptHit := []byte("#!/bin/bash\nJAVA_OPTS=-Dspring.datasource.hikari.data-source-properties.preferQueryMode=simple\nexec java -jar \"$0\"\n")
	img := imageOf(t, layerOf(t, map[string][]byte{
		"app/app.jar":        append(append([]byte{}, script...), jar...),
		"app/other":          append(append([]byte{}, scriptHit...), zipOf(t, map[string][]byte{"x.txt": []byte("nothing")})...),
		"usr/local/bin/tool": []byte("#!/bin/sh\necho preferQueryMode is not a zip\n"),
	}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range res.Hits {
		got[h.Where] = true
	}
	for _, want := range []string{
		"/app/app.jar!/BOOT-INF/classes/application.properties",
		"/app/other (launch script)",
		"/usr/local/bin/tool",
	} {
		if !got[want] {
			t.Errorf("missing hit %q", want)
		}
	}
	if len(res.Hits) != 3 || len(res.Gaps) != 0 {
		t.Fatalf("hits = %+v gaps = %v", res.Hits, res.Gaps)
	}
}

func TestImageInspectionReportsUnsearchedFormats(t *testing.T) {
	// A zstd frame whose header demands a 512 MiB window (descriptor
	// exponent 19: 2^(10+19)) must not be decoded. One raw, last block.
	payload := []byte("preferQueryMode=simple")
	bigWindow := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 19 << 3}
	blockHeader := uint32(len(payload))<<3 | 1
	bigWindow = append(bigWindow, byte(blockHeader), byte(blockHeader>>8), byte(blockHeader>>16))
	bigWindow = append(bigWindow, payload...)
	// A zip appended to a binary that doesn't look like an archive, and a
	// zip library that merely contains the signatures.
	binary := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, zipOf(t, map[string][]byte{"cfg": []byte("x")})...)
	zipLib := []byte("\x7fELF code PK\x05\x06 PK\x01\x02 PK\x03\x04 more code")
	// An xz stream whose header asks for a 1 GiB dictionary (LZMA2 dict
	// byte 38 = 2^30), built by hand: stream header, block header with one
	// LZMA2 filter, then junk.
	bigXz := xzWithDict(t, 38)
	img := imageOf(t, layerOf(t, map[string][]byte{
		"a/conf.zst":  bigWindow,
		"b/conf.xz":   bigXz,
		"c/conf.7z":   {'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4},
		"d/server":    binary,
		"e/libzip.so": zipLib,
	}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(res.Gaps, "\n")
	for _, want := range []string{"/a/conf.zst", "/b/conf.xz", "/c/conf.7z: 7z data not searched", "/d/server: zip archive appended to the file was not searched"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing gap %q in %q", want, res.Gaps)
		}
	}
	if len(res.Gaps) != 4 {
		t.Fatalf("gaps = %q", res.Gaps)
	}
}

// xzWithDict returns the start of an xz stream whose single block uses an
// LZMA2 filter with the given dictionary-size byte (2^(dict/2+12) bytes).
func xzWithDict(t *testing.T, dict byte) []byte {
	t.Helper()
	header := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x01} // magic, flags: CRC32
	header = append(header, crc32le(header[6:8])...)
	// Block header: size byte ((n+1)*4 = 12), flags (1 filter), filter ID
	// 0x21 (LZMA2), props size 1, dict byte, padding, CRC32.
	block := []byte{0x02, 0x00, 0x21, 0x01, dict, 0x00, 0x00, 0x00}
	block = append(block, crc32le(block)...)
	// An LZMA2 chunk header that resets the dictionary, then junk.
	return append(append(header, block...), 0xe0, 0x00, 0x10, 0x00, 0x10, 0x5d, 0, 0, 0, 0)
}

func crc32le(b []byte) []byte {
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, crc32.ChecksumIEEE(b))
	return out
}

// xzNothing is: printf 'nothing to see here\n' | xz -c --check=crc32
var xzNothing = []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x18, 0x14, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0xfa, 0xdb, 0x09, 0xf5, 0x01, 0x00, 0x13, 0x6e, 0x6f, 0x74, 0x68, 0x69, 0x6e, 0x67, 0x20, 0x74, 0x6f, 0x20, 0x73, 0x65,
	0x65, 0x20, 0x68, 0x65, 0x72, 0x65, 0x0a, 0x00, 0x69, 0xda, 0xbc, 0x79, 0x00, 0x01, 0x30, 0x14, 0xa5, 0x57, 0x1a, 0xe5, 0x90, 0x42, 0x99, 0x0d,
	0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a}

// xzHit is: printf 'preferQueryMode=simple\n' | xz -c --check=crc32
var xzHit = []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x1b, 0x17, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0xef, 0x92, 0xa2, 0x34, 0x01, 0x00, 0x16, 0x70, 0x72, 0x65, 0x66, 0x65, 0x72, 0x51, 0x75, 0x65, 0x72, 0x79, 0x4d, 0x6f,
	0x64, 0x65, 0x3d, 0x73, 0x69, 0x6d, 0x70, 0x6c, 0x65, 0x0a, 0x00, 0x00, 0x94, 0x7d, 0xef, 0xbe, 0x00, 0x01, 0x33, 0x17, 0xdc, 0x55, 0x3e, 0x57,
	0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a}

func TestImageInspectionConcatenatedStreamsThroughTar(t *testing.T) {
	// The hit is in the second stream; read through the image's tar layer,
	// which returns the last data together with io.EOF.
	img := imageOf(t, layerOf(t, map[string][]byte{
		"opt/two.xz": append(append([]byte{}, xzNothing...), xzHit...),
		"opt/two.gz": append(gzipOf(t, []byte("nothing")), gzipOf(t, []byte("preferQueryMode=simple"))...),
	}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range res.Hits {
		got[h.Where] = true
	}
	if !got["/opt/two.xz!/"] || !got["/opt/two.gz!/"] || len(res.Gaps) != 0 {
		t.Fatalf("hits = %+v gaps = %v", res.Hits, res.Gaps)
	}
}

func TestImageInspectionAppendedZipVariants(t *testing.T) {
	inner := zipOf(t, map[string][]byte{"cfg": []byte("preferQueryMode=simple")})
	// zip64-style end record: entry count and directory size set to the
	// zip64 markers.
	zip64ish := append([]byte{}, inner...)
	eocd := bytes.LastIndex(zip64ish, []byte("PK\x05\x06"))
	binary.LittleEndian.PutUint16(zip64ish[eocd+8:], 0xffff)
	binary.LittleEndian.PutUint16(zip64ish[eocd+10:], 0xffff)
	binary.LittleEndian.PutUint32(zip64ish[eocd+12:], 0xffffffff)
	elf := []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}
	img := imageOf(t, layerOf(t, map[string][]byte{
		"a/trailing": append(append(append([]byte{}, elf...), inner...), '\n'),
		"b/zip64":    append(append([]byte{}, elf...), zip64ish...),
		// A zip library: signatures followed by code, not a valid record.
		"c/libzip.so": append(append([]byte{}, elf...), []byte("PK\x05\x06\x01\x00\x02\x00\x03\x00\x04\x00 code continues here, PK\x01\x02")...),
	}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(res.Gaps, "\n")
	if len(res.Gaps) != 2 || !strings.Contains(joined, "/a/trailing: zip archive appended") || !strings.Contains(joined, "/b/zip64: zip archive appended") {
		t.Fatalf("gaps = %q", res.Gaps)
	}
}

func TestImageInspectionLaunchScriptContainingZipSignature(t *testing.T) {
	// Script text after a literal PK\x03\x04 is still searched.
	script := []byte("#!/bin/sh\n# marker PK\x03\x04 in a comment\nJAVA_OPTS=-DpreferQueryMode=simple\n")
	jar := zipOf(t, map[string][]byte{"a.txt": []byte("nothing")})
	img := imageOf(t, layerOf(t, map[string][]byte{"app/app.jar": append(append([]byte{}, script...), jar...)}))
	res, err := (&RegistryImageSource{}).inspectImage(context.Background(), img, &rule)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Where != "/app/app.jar (launch script)" || len(res.Gaps) != 0 {
		t.Fatalf("hits = %+v gaps = %v", res.Hits, res.Gaps)
	}
}

func TestDecompressXzKeepsLaterStreamsWhenEOFArrivesWithData(t *testing.T) {
	// archive/tar (behind bufio for large reads) returns the last data
	// together with io.EOF; iotest.DataErrReader does the same.
	two := append(append([]byte{}, xzNothing...), xzHit...)
	dr, closer, err := decompress(kindXz, iotest.DataErrReader(bytes.NewReader(two)))
	if err != nil {
		t.Fatal(err)
	}
	defer closer()
	out, err := io.ReadAll(dr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("preferQueryMode=simple")) {
		t.Fatalf("second stream lost: %q", out)
	}
}
