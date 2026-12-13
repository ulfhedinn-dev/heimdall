package registry

import (
	"context"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

type mapGetter map[types.NamespacedName]corev1.Secret

func (m mapGetter) GetSecret(_ context.Context, ns, name string) (*corev1.Secret, error) {
	s, ok := m[types.NamespacedName{Namespace: ns, Name: name}]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
	}
	return &s, nil
}

type failingResolver struct{}

func (failingResolver) SecretsForPod(context.Context, string, string) ([]corev1.Secret, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "gone")
}

func TestPullSecretProviderFallback(t *testing.T) {
	key := types.NamespacedName{Namespace: "heimdall", Name: "heimdall-registry"}
	own := corev1.Secret{
		Type: corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{corev1.DockerConfigJsonKey: []byte(`{"auths":{"registry.ulfhedinn.net":{"username":"heimdall-pull","password":"pw"}}}`)},
	}
	p := NewPullSecretProvider(failingResolver{}).WithPod("web", "gone")
	p.Fallback = []types.NamespacedName{{Namespace: "heimdall", Name: "missing"}, key}
	p.FallbackGetter = mapGetter{key: own}

	// The pod is gone: the fallback secret still yields credentials for the
	// registry it covers.
	auth, err := p.GetCredentials(context.Background(), "registry.ulfhedinn.net/heimdall:0.1.1")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := auth.Authorization()
	if cfg.Username != "heimdall-pull" || cfg.Password != "pw" {
		t.Fatalf("got %+v", cfg)
	}

	// No pod at all (base chain provider) works the same way.
	base := NewPullSecretProvider(failingResolver{})
	base.Fallback, base.FallbackGetter = p.Fallback, p.FallbackGetter
	if auth, _ := base.GetCredentials(context.Background(), "registry.ulfhedinn.net/heimdall:0.1.1"); auth == authn.Anonymous {
		t.Fatal("base provider ignored fallback")
	}

	// Other registries are unaffected: the pod lookup error still surfaces.
	if _, err := p.GetCredentials(context.Background(), "ghcr.io/org/app"); err == nil {
		t.Fatal("expected pod lookup error for a registry the fallback does not cover")
	}
}
