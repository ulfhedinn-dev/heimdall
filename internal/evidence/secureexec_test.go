package evidence

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// modeLayer builds a layer from headers (content is empty).
func modeLayer(t *testing.T, hdrs ...*tar.Header) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range hdrs {
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(h); err != nil {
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

func TestSecureExecFilesFromHeaders(t *testing.T) {
	img := imageOf(t,
		modeLayer(t,
			&tar.Header{Name: "usr/bin/su", Mode: 0o4755},
			&tar.Header{Name: "usr/bin/wall", Mode: 0o2755},
			&tar.Header{Name: "usr/bin/ping", Mode: 0o755, PAXRecords: map[string]string{capabilityXattr: "\x01\x00\x00\x02"}, Format: tar.FormatPAX},
			&tar.Header{Name: "usr/bin/ls", Mode: 0o755},
			&tar.Header{Name: "var/mail", Mode: 0o2775, Typeflag: tar.TypeDir}, // setgid directory: not a program
		),
		// A later layer deletes su.
		modeLayer(t, &tar.Header{Name: "usr/bin/.wh.su", Mode: 0o644}),
	)
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	res, err := secureExecFiles(context.Background(), tar.NewReader(fs))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/bin/ping (file capabilities)", "/usr/bin/wall (setgid)"}
	if res.Count != 2 || strings.Join(res.Files, "|") != strings.Join(want, "|") || res.Searched != 3 {
		t.Fatalf("res = %+v", res)
	}
}

type fakeSecureExec struct {
	res   SecureExecImage
	err   error
	calls int
}

func (f *fakeSecureExec) InspectSecureExec(context.Context, string, string, authn.Authenticator) (SecureExecImage, error) {
	f.calls++
	return f.res, f.err
}

func TestSecureExecVerdicts(t *testing.T) {
	ape := func(v *bool) func(*corev1.Pod) {
		return func(p *corev1.Pod) {
			p.Spec.NodeName = "n1"
			if v != nil {
				p.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{AllowPrivilegeEscalation: v}
			}
		}
	}
	withPVC := func(p *corev1.Pod) {
		ape(nil)(p)
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "d"}}})
		p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "data", MountPath: "/data"})
	}
	clean := &fakeSecureExec{res: SecureExecImage{Searched: 40}}
	for _, tc := range []struct {
		name   string
		pod    func(*corev1.Pod)
		nodes  []client.Object
		image  *fakeSecureExec
		status scanner.AssessmentStatus
		first  string
		reads  bool
	}{
		{"no_new_privs everywhere", ape(boolp(false)), nil, &fakeSecureExec{err: io.EOF}, scanner.AssessmentNotAffected, "no running container can start", false},
		{"escalation allowed, setuid file", ape(nil), []client.Object{node("n1", "linux", "arm64")}, &fakeSecureExec{res: SecureExecImage{Count: 1, Files: []string{"/usr/bin/su (setuid)"}, Searched: 40}}, scanner.AssessmentAffected, "a program that gains privileges", true},
		{"escalation allowed, clean image", ape(boolp(true)), []client.Object{node("n1", "linux", "arm64")}, clean, scanner.AssessmentNotAffected, "no running container can start", true},
		{"clean image, PVC mounted", withPVC, []client.Object{node("n1", "linux", "arm64")}, clean, scanner.AssessmentUnknown, "could not rule out", true},
		{"clean image, other platform", ape(nil), []client.Object{node("n1", "linux", "amd64")}, clean, scanner.AssessmentUnknown, "could not rule out", true},
		{"image error", ape(nil), []client.Object{node("n1", "linux", "arm64")}, &fakeSecureExec{err: io.ErrUnexpectedEOF}, scanner.AssessmentUnknown, "could not rule out", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := &fakeSecureExec{res: tc.image.res, err: tc.image.err}
			c := newFakeClient(t, append(append(cleanConfigMaps(), appPod(tc.pod)), tc.nodes...)...)
			e := &Engine{Mode: ModeSuggest, SecureExecRules: DefaultSecureExecRules(), SecureExecImages: img,
				Pods: &PodInspector{Pods: c, Objects: c}, ScanPlatform: v1.Platform{OS: "linux", Architecture: "arm64"},
				Clock: func() time.Time { return time.Unix(0, 0) }}
			rep := reportWith(scanner.Finding{VulnID: "CVE-2026-136270", PackageName: "libc6"}, scanner.Finding{VulnID: "CVE-2026-136270", PackageName: "musl"})
			e.Assess(context.Background(), testInv(), rep, nil)
			a := rep.Findings[0].Assessment
			if a == nil || a.Status != tc.status || !strings.HasPrefix(a.Evidence[0], tc.first) {
				t.Fatalf("assessment = %+v", a)
			}
			if rep.Findings[1].Assessment != nil {
				t.Error("musl finding assessed")
			}
			if (img.calls > 0) != tc.reads {
				t.Errorf("image read = %v, want %v", img.calls > 0, tc.reads)
			}
			ev := strings.Join(a.Evidence, "\n")
			if tc.status != scanner.AssessmentNotAffected && tc.reads && !strings.Contains(ev, "allowPrivilegeEscalation: false on web/api-1/api would rule it out") {
				t.Errorf("evidence lacks the fix: %s", ev)
			}
			if tc.status == scanner.AssessmentNotAffected && (a.Justification != "vulnerable_code_not_in_execute_path" || !strings.Contains(ev, "not covered:")) {
				t.Errorf("not-affected evidence: %+v", a)
			}
		})
	}
}

func TestSecureExecNoPods(t *testing.T) {
	c := newFakeClient(t)
	e := &Engine{Mode: ModeSuggest, SecureExecRules: DefaultSecureExecRules(), SecureExecImages: &fakeSecureExec{}, Pods: &PodInspector{Pods: c, Objects: c}}
	rep := reportWith(scanner.Finding{VulnID: "CVE-2026-136270", PackageName: "libc-bin"})
	e.Assess(context.Background(), testInv(), rep, nil)
	if a := rep.Findings[0].Assessment; a == nil || a.Status != scanner.AssessmentUnknown || !strings.Contains(strings.Join(a.Evidence, " "), "no running pod") {
		t.Fatalf("assessment = %+v", a)
	}
}

func boolp(b bool) *bool { return &b }

func TestSecureExecFilesCountsHardLinks(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range []*tar.Header{
		{Name: "usr/bin/real", Mode: 0o755, Typeflag: tar.TypeReg},
		{Name: "usr/bin/su", Mode: 0o4755, Typeflag: tar.TypeLink, Linkname: "usr/bin/real"},
		{Name: "usr/bin/plain", Mode: 0o755, Typeflag: tar.TypeLink, Linkname: "usr/bin/real"},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := secureExecFiles(context.Background(), tar.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || len(res.Files) != 1 || res.Files[0] != "/usr/bin/su (setuid)" {
		t.Fatalf("res = %+v", res)
	}
}
