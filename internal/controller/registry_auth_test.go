package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	hregistry "github.com/ulfhedinn-dev/heimdall/internal/registry"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

const (
	regUser = "heimdall-pull"
	regPass = "s3cret"
)

// authRegistry starts an in-memory registry that answers 401 unless the
// request carries the expected basic credentials, and pushes one image.
// It returns the image reference (host:port/app:1).
func authRegistry(t *testing.T) string {
	t.Helper()
	inner := registry.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != regUser || p != regPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	ref := host + "/app:1"
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := name.NewTag(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img, remote.WithAuth(&authn.Basic{Username: regUser, Password: regPass})); err != nil {
		t.Fatal(err)
	}
	return ref
}

// registryScanner stands in for Trivy: it talks to the registry with the
// credentials the controller hands it, so a wrong or missing credential fails
// the scan the way it would against a private registry.
type registryScanner struct{ fakeScanner }

func (s *registryScanner) Scan(ctx context.Context, req scanner.Request) (*scanner.Report, error) {
	ref, err := name.ParseReference(req.ImageRef)
	if err != nil {
		return nil, err
	}
	auth := req.Auth
	if auth == nil {
		auth = authn.Anonymous
	}
	if _, err := remote.Head(ref, remote.WithContext(ctx), remote.WithAuth(auth)); err != nil {
		return nil, fmt.Errorf("pull %s: %w", req.ImageRef, err)
	}
	return s.fakeScanner.Scan(ctx, req)
}

func pullSecret(ns, name, host, user, pass string) *corev1.Secret {
	cfg, _ := json.Marshal(map[string]any{"auths": map[string]any{host: map[string]string{"username": user, "password": pass}}})
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Type:       corev1.SecretTypeDockerConfigJson,
		Data:       map[string][]byte{corev1.DockerConfigJsonKey: cfg},
	}
}

// reconcileScan runs one reconcile of an inventory for ref, with the
// credential chain wired as in cmd/operator/main.go, and returns the scanner
// and the stored inventory.
func reconcileScan(t *testing.T, ref string, fallback []types.NamespacedName, objs ...client.Object) (*registryScanner, heimdallv1alpha1.ImageInventory) {
	t.Helper()
	ctx := context.Background()
	inv := testInventory(1)
	inv.Spec.ImageRef = ref
	c := newClient(t, append([]client.Object{inv}, objs...)...)

	resolver := &ClientSecretResolver{Client: c}
	ps := hregistry.NewPullSecretProvider(resolver)
	ps.Fallback = fallback
	ps.FallbackGetter = resolver

	sc := &registryScanner{}
	now := time.Now()
	r := &ImageScanReconciler{
		Client: c, Scheme: c.Scheme(), Scanner: sc, Alerter: &recordingAlerter{},
		Creds: hregistry.NewChain(ps), Interval: time.Hour, Clock: func() time.Time { return now },
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: inv.Name}}); err != nil {
		t.Fatal(err)
	}
	var got heimdallv1alpha1.ImageInventory
	if err := c.Get(ctx, types.NamespacedName{Name: inv.Name}, &got); err != nil {
		t.Fatal(err)
	}
	return sc, got
}

func podWithPullSecrets(secrets ...string) *corev1.Pod {
	pod := testPod("web", "p", "u", map[string]string{"c": digestA})
	for _, s := range secrets {
		pod.Spec.ImagePullSecrets = append(pod.Spec.ImagePullSecrets, corev1.LocalObjectReference{Name: s})
	}
	return pod
}

func requireScanned(t *testing.T, sc *registryScanner, inv heimdallv1alpha1.ImageInventory) {
	t.Helper()
	if sc.calls != 1 || inv.Status.ScanResult == heimdallv1alpha1.ScanResultError || inv.Status.LastScannedAt == nil {
		t.Fatalf("scan did not succeed: calls=%d status=%+v", sc.calls, inv.Status)
	}
}

func requireScanFailed(t *testing.T, inv heimdallv1alpha1.ImageInventory) {
	t.Helper()
	if inv.Status.ScanResult != heimdallv1alpha1.ScanResultError {
		t.Fatalf("expected the scan to fail, status=%+v", inv.Status)
	}
	if msg := strings.ToLower(inv.Status.LastError); !strings.Contains(msg, "401") && !strings.Contains(msg, "unauthorized") {
		t.Fatalf("expected an authorization failure, LastError=%q", inv.Status.LastError)
	}
}

func TestScanUsesPodPullSecretsForPrivateRegistry(t *testing.T) {
	ref := authRegistry(t)
	host := strings.SplitN(ref, "/", 2)[0]
	sc, inv := reconcileScan(t, ref, nil,
		podWithPullSecrets("regcred"),
		pullSecret("web", "regcred", host, regUser, regPass))
	requireScanned(t, sc, inv)
}

func TestScanWithoutAnyCredentialsFailsOnPrivateRegistry(t *testing.T) {
	ref := authRegistry(t)
	// Control: proves the registry really enforces auth, so the passing cases
	// below are meaningful.
	_, inv := reconcileScan(t, ref, nil, podWithPullSecrets())
	requireScanFailed(t, inv)
}

func TestScanWrongPodPullSecretFails(t *testing.T) {
	ref := authRegistry(t)
	host := strings.SplitN(ref, "/", 2)[0]
	_, inv := reconcileScan(t, ref, nil,
		podWithPullSecrets("regcred"),
		pullSecret("web", "regcred", host, regUser, "wrong"))
	requireScanFailed(t, inv)
}

func TestScanFallsBackToConfiguredSecretWhenNoPodExists(t *testing.T) {
	ref := authRegistry(t)
	host := strings.SplitN(ref, "/", 2)[0]
	fb := types.NamespacedName{Namespace: "heimdall", Name: "fallback"}
	// The inventory still lists a pod, but it is gone (image no longer runs).
	sc, inv := reconcileScan(t, ref, []types.NamespacedName{{Namespace: "heimdall", Name: "missing"}, fb},
		pullSecret(fb.Namespace, fb.Name, host, regUser, regPass))
	requireScanned(t, sc, inv)
}

func TestScanFallsBackWhenPodHasNoMatchingPullSecret(t *testing.T) {
	ref := authRegistry(t)
	host := strings.SplitN(ref, "/", 2)[0]
	fb := types.NamespacedName{Namespace: "heimdall", Name: "fallback"}
	sc, inv := reconcileScan(t, ref, []types.NamespacedName{fb},
		podWithPullSecrets("other"),
		pullSecret("web", "other", "ghcr.io", "u", "p"),
		pullSecret(fb.Namespace, fb.Name, host, regUser, regPass))
	requireScanned(t, sc, inv)
}

func TestPodPullSecretWinsOverFallback(t *testing.T) {
	ref := authRegistry(t)
	host := strings.SplitN(ref, "/", 2)[0]
	fb := types.NamespacedName{Namespace: "heimdall", Name: "fallback"}
	// A bad fallback must not matter when the pod's own secret works.
	sc, inv := reconcileScan(t, ref, []types.NamespacedName{fb},
		podWithPullSecrets("regcred"),
		pullSecret("web", "regcred", host, regUser, regPass),
		pullSecret(fb.Namespace, fb.Name, host, "someone", "else"))
	requireScanned(t, sc, inv)
}
