// heimdall-ui serves the Heimdall operator UI. It authenticates every request
// (except /healthz) by verifying the Cloudflare Access JWT itself, and reads
// ImageInventory, VulnerabilityReport and VerdictOverride through an informer cache;
// its only write is creating VerdictOverrides.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"go.uber.org/zap/zapcore"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/ui"
)

var (
	scheme  = runtime.NewScheme()
	version = "dev"
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(heimdallv1alpha1.AddToScheme(scheme))
}

func main() {
	var (
		addr       = flag.String("bind-address", ":8090", "Address the UI listens on.")
		teamDomain = flag.String("access-team-domain", os.Getenv("HEIMDALL_UI_ACCESS_TEAM_DOMAIN"), "Cloudflare Access team domain URL, e.g. https://example.cloudflareaccess.com. Required.")
		audience   = flag.String("access-audience", os.Getenv("HEIMDALL_UI_ACCESS_AUDIENCE"), "Cloudflare Access application AUD tag(s), comma separated. Required.")
	)
	zopts := zap.Options{TimeEncoder: zapcore.ISO8601TimeEncoder}
	zopts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zopts)))
	log := ctrl.Log.WithName("ui")

	issuer, auds, err := authConfig(*teamDomain, *audience)
	if err != nil {
		log.Error(err, "invalid auth configuration; refusing to start without authentication")
		os.Exit(1)
	}

	restCfg, err := ctrl.GetConfig()
	if err != nil {
		log.Error(err, "kubeconfig")
		os.Exit(1)
	}
	// Read-only informer cache; managedFields are dropped to save memory.
	c, err := cache.New(restCfg, cache.Options{
		Scheme: scheme,
		ByObject: map[client.Object]cache.ByObject{
			&heimdallv1alpha1.ImageInventory{}:      {},
			&heimdallv1alpha1.VulnerabilityReport{}: {},
			&heimdallv1alpha1.VerdictOverride{}:     {},
		},
		DefaultTransform: cache.TransformStripManagedFields(),
	})
	if err != nil {
		log.Error(err, "cache")
		os.Exit(1)
	}
	ctx := ctrl.SetupSignalHandler()
	go func() {
		if err := c.Start(ctx); err != nil {
			log.Error(err, "cache stopped")
			os.Exit(1)
		}
	}()

	var synced atomic.Bool
	go func() { synced.Store(c.WaitForCacheSync(ctx)) }()
	// Writes go through an uncached client that is only ever used to create
	// VerdictOverrides; RBAC grants nothing else. Events record the audit trail.
	writer, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		log.Error(err, "write client")
		os.Exit(1)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		log.Error(err, "clientset")
		os.Exit(1)
	}
	bc := record.NewBroadcaster()
	bc.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: cs.CoreV1().Events("")})
	defer bc.Shutdown()
	srv := &ui.Server{Reader: c, Ready: synced.Load, Actions: &ui.Actions{
		Writer:   writer,
		Recorder: bc.NewRecorder(scheme, corev1.EventSource{Component: "heimdall-ui"}),
		CSRF:     ui.NewCSRF(),
	}}
	verifier := &ui.Verifier{Issuer: issuer, Audiences: auds, Keys: ui.NewJWKSCache(issuer), Leeway: 30 * time.Second}
	handler := ui.Middleware(verifier, func(r *http.Request, err error) {
		log.Info("rejected request", "path", r.URL.Path, "reason", err.Error())
	}, srv.Routes())

	hs := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("starting", "addr", *addr, "version", version, "issuer", issuer, "audiences", len(auds))
	err = hs.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error(err, "server")
		bc.Shutdown()
		os.Exit(1) //nolint:gocritic // Shutdown is called explicitly above
	}
}

// authConfig validates the Access settings. Both are mandatory: the UI never
// runs unauthenticated.
func authConfig(teamDomain, audience string) (string, []string, error) {
	u, err := url.Parse(strings.TrimRight(teamDomain, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return "", nil, fmt.Errorf("--access-team-domain must be an https URL such as https://example.cloudflareaccess.com, got %q", teamDomain)
	}
	var auds []string
	for _, a := range strings.Split(audience, ",") {
		if a = strings.TrimSpace(a); a != "" {
			auds = append(auds, a)
		}
	}
	if len(auds) == 0 {
		return "", nil, errors.New("--access-audience is required")
	}
	return u.Scheme + "://" + u.Host, auds, nil
}
