package evidence

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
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
	if res.Files != 1 || res.Entries != 3 {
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
		layerOf(t, map[string][]byte{"app/old.properties": []byte("preferQueryMode=simple"), "app/broken.jar": []byte("not a zip")}),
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
		"pod web/api-1 container api: CSI volume vault (driver secrets-store.csi.k8s.io) not inspected",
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
			if a == nil || a.Status != tc.status || a.Applied != tc.applied || a.Rule != rule.ID || a.RuleVersion != 1 || !a.AssessedAt.Equal(now) {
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
	// Errors are not cached.
	failing := &fakeImages{err: errors.New("timeout")}
	e = &Engine{Rules: DefaultRules(), Mode: ModeSuggest, Images: failing, Pods: &PodInspector{Pods: c, Objects: c}}
	e.Assess(ctx, testInv(), reportWith(pgFinding()), nil)
	e.Assess(ctx, testInv(), reportWith(pgFinding()), nil)
	if failing.calls != 2 {
		t.Fatalf("failed search cached: %d calls", failing.calls)
	}
	// Nothing covered: no image search at all.
	e.Assess(ctx, testInv(), reportWith(scanner.Finding{VulnID: "CVE-1"}), nil)
	if failing.calls != 2 {
		t.Fatal("searched an image without covered findings")
	}
	off := &Engine{Rules: DefaultRules(), Mode: ModeOff, Images: images}
	rep := reportWith(pgFinding())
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
