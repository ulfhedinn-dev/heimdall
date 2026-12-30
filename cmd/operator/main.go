// Heimdall is a Kubernetes operator that maintains an inventory of container
// images running on a cluster and continuously scans each unique image for
// known vulnerabilities.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	goruntime "runtime"
	"strings"
	"time"
	_ "time/tzdata" // --digest-timezone works without zoneinfo in the image

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"go.uber.org/zap/zapcore"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
	"github.com/ulfhedinn-dev/heimdall/internal/controller"
	"github.com/ulfhedinn-dev/heimdall/internal/evidence"
	"github.com/ulfhedinn-dev/heimdall/internal/registry"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

var (
	scheme = runtime.NewScheme()

	// version is set at build time via -ldflags "-X main.version=…".
	version = "dev"
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(heimdallv1alpha1.AddToScheme(scheme))
}

type config struct {
	metricsAddr     string
	probeAddr       string
	enableLeader    bool
	leaderID        string
	scanInterval    time.Duration
	scanConcurrency int
	scanTimeout     time.Duration
	scanCooldown    time.Duration

	slackWebhook string
	minSeverity  string
	uiBaseURL    string
	batchQuiet   time.Duration
	batchMaxWait time.Duration
	digestTime   string
	digestTZ     string

	trivyCacheDir string
	trivyOffline  bool

	ecrEnabled bool
	ecrRegion  string
	gcrEnabled bool

	fallbackPullSecrets string

	falsePositiveMode           string
	falsePositiveAutoRules      string
	falsePositiveAutoNamespaces string
	falsePositiveReadSecrets    bool
	falsePositiveGoSymbols      bool
	falsePositiveLinkage        bool
	goMaxBinaryMiB              int
	goMaxImageMiB               int

	staleAfter        time.Duration
	maxStaleAfter     time.Duration
	graceMultiplier   float64
	staleScanInterval time.Duration
	historicalAfter   time.Duration
	legacyCleanup     string
	legacyIncludeIdle bool
	legacyMaxDelete   int
	slaCritical       time.Duration
	slaHigh           time.Duration
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.metricsAddr, "metrics-bind-address", ":8080", "The address the metric endpoint binds to.")
	flag.StringVar(&cfg.probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&cfg.enableLeader, "leader-elect", false, "Enable leader election for controller manager.")
	flag.StringVar(&cfg.leaderID, "leader-election-id", "heimdall.heimdall.ulfhedinn.dev", "Leader election resource name.")
	flag.DurationVar(&cfg.scanInterval, "scan-interval", time.Hour, "How often to rescan each unique image digest.")
	flag.IntVar(&cfg.scanConcurrency, "scan-concurrency", 1, "Inventory records reconciled in parallel. Trivy scans themselves always run one at a time.")
	flag.DurationVar(&cfg.scanTimeout, "scan-timeout", 10*time.Minute, "Maximum duration of a single image scan.")
	flag.DurationVar(&cfg.scanCooldown, "scan-cooldown", 30*time.Second, "Pause between consecutive scans, to limit load on small nodes.")

	flag.DurationVar(&cfg.staleAfter, "stale-after", 30*24*time.Hour, "How long an image may go unseen before it is stale. Extended for images with a CronJob schedule or an observed run cadence; overridden by the heimdall.ulfhedinn.dev/stale-after pod annotation.")
	flag.DurationVar(&cfg.maxStaleAfter, "max-stale-after", 365*24*time.Hour, "Upper bound for a computed grace window (an annotation override is exempt).")
	flag.Float64Var(&cfg.graceMultiplier, "grace-multiplier", 2, "Grace window as a multiple of a CronJob schedule interval or observed run cadence.")
	flag.DurationVar(&cfg.staleScanInterval, "stale-scan-interval", 7*24*time.Hour, "Rescan cadence for stale images (no pod and past the grace window).")
	flag.DurationVar(&cfg.historicalAfter, "historical-after", 90*24*time.Hour, "How long an image stays stale before it is marked historical and leaves the vulnerability metrics. Seeing the image again restarts this timer.")
	flag.StringVar(&cfg.legacyCleanup, "legacy-cleanup", envOrDefault("HEIMDALL_LEGACY_CLEANUP", "off"), "One-time startup cleanup of inventories from before owners were recorded (not running, no recorded owner, stale or historical, no verdict override): off, dry-run (log candidates only) or delete.")
	flag.BoolVar(&cfg.legacyIncludeIdle, "legacy-cleanup-include-idle", false, "Also let the legacy cleanup remove Idle images still inside their grace window. That drops their findings from the exposure totals.")
	flag.IntVar(&cfg.legacyMaxDelete, "legacy-cleanup-max-delete", 0, "Most inventories one legacy cleanup run may delete; with more candidates it deletes none. Set it to the candidate count a dry run reported.")
	flag.DurationVar(&cfg.slaCritical, "sla-critical", 7*24*time.Hour, "CVE-resolution SLA for CRITICAL findings that have a fix.")
	flag.DurationVar(&cfg.slaHigh, "sla-high", 30*24*time.Hour, "CVE-resolution SLA for HIGH findings that have a fix.")

	flag.StringVar(&cfg.slackWebhook, "slack-webhook-url", envOrDefault("HEIMDALL_SLACK_WEBHOOK", ""), "Slack incoming webhook URL. Empty disables alerts.")
	flag.StringVar(&cfg.minSeverity, "min-severity", envOrDefault("HEIMDALL_MIN_SEVERITY", "HIGH"), "Minimum severity for Slack alerts (LOW|MEDIUM|HIGH|CRITICAL).")
	flag.DurationVar(&cfg.batchQuiet, "alert-batch-quiet", alert.DefaultBatchQuiet, "Batch Slack alerts: send one message once no new image has been queued for this long. 0 sends one message per image immediately.")
	flag.DurationVar(&cfg.batchMaxWait, "alert-batch-max-wait", alert.DefaultBatchMaxWait, "Upper bound on how long a batched alert waits after its first image.")
	flag.StringVar(&cfg.digestTime, "digest-time", envOrDefault("HEIMDALL_DIGEST_TIME", "08:00"), "Time of day (HH:MM) of the daily Slack digest: overdue and due-soon fixes, and new findings that are not alerted immediately. \"off\" disables it.")
	flag.StringVar(&cfg.digestTZ, "digest-timezone", envOrDefault("HEIMDALL_DIGEST_TIMEZONE", "UTC"), "IANA time zone of --digest-time, e.g. Europe/Oslo.")
	flag.StringVar(&cfg.uiBaseURL, "ui-base-url", envOrDefault("HEIMDALL_UI_BASE_URL", ""), "Public URL of the Heimdall UI (e.g. https://heimdall.example.com). Alerts link to it; empty means no links.")

	flag.StringVar(&cfg.trivyCacheDir, "trivy-cache-dir", envOrDefault("TRIVY_CACHE_DIR", "/var/cache/heimdall/trivy"), "Trivy cache directory.")
	flag.BoolVar(&cfg.trivyOffline, "trivy-offline", envTrue("TRIVY_OFFLINE"), "Skip Trivy DB updates (expects a pre-populated cache).")

	flag.BoolVar(&cfg.ecrEnabled, "ecr-enabled", envTrue("HEIMDALL_ECR_ENABLED"), "Enable the ECR credential provider (uses IRSA).")
	flag.StringVar(&cfg.ecrRegion, "ecr-region", envOrDefault("AWS_REGION", ""), "Override region for the ECR credential provider.")
	flag.BoolVar(&cfg.gcrEnabled, "gcr-enabled", true, "Enable the GCR/Artifact Registry credential provider (Google ADC / Workload Identity).")
	flag.StringVar(&cfg.fallbackPullSecrets, "fallback-pull-secrets", envOrDefault("HEIMDALL_FALLBACK_PULL_SECRETS", ""), "Comma-separated namespace/name list of dockerconfigjson Secrets used when a pod's own pull secrets give no credentials (for example once no pod runs the image any more).")

	opts := zap.Options{Development: false, TimeEncoder: zapcore.ISO8601TimeEncoder}
	flag.StringVar(&cfg.falsePositiveMode, "false-positive-mode", envOrDefault("HEIMDALL_FALSE_POSITIVE_MODE", "suggest"), "What a not-affected verdict from a false-positive rule does: off (rules don't run), suggest (mark the finding in alerts, keep alerting and counting it) or auto (retire it: no alert, not counted).")
	flag.StringVar(&cfg.falsePositiveAutoRules, "false-positive-auto-rules", "", "Comma-separated rule IDs whose not-affected verdicts are applied even in suggest mode.")
	flag.StringVar(&cfg.falsePositiveAutoNamespaces, "false-positive-auto-namespaces", "", "Comma-separated namespaces: not-affected verdicts are applied in suggest mode when every pod running the image is in one of them.")
	flag.BoolVar(&cfg.falsePositiveGoSymbols, "false-positive-go-symbols", true, "Rule out Go CVEs when no executable in the image links the symbols the Go vulnerability database names (embedded snapshot, no network). Reads the image's executables one at a time.")
	flag.BoolVar(&cfg.falsePositiveLinkage, "false-positive-linkage", true, "Rule out native library CVEs (OpenSSL QUIC, zlib gz file API, musl regcomp, samba/ldb) when no ELF file in the image links the library or imports the vulnerable entry points. Reads the image once per digest, one file at a time. Its table is unverified, so its verdicts are shown for review and never applied automatically.")
	flag.IntVar(&cfg.goMaxBinaryMiB, "false-positive-go-max-binary-mib", 256, "Executables larger than this are not read by the Go symbol rule (the finding stays Unknown).")
	flag.IntVar(&cfg.goMaxImageMiB, "false-positive-go-max-image-mib", 1024, "Most executable bytes the Go symbol rule reads from one image.")
	flag.BoolVar(&cfg.falsePositiveReadSecrets, "false-positive-read-secrets", false, "Let false-positive rules search the Secrets a container reads (only match/no match is recorded). When off, a container reading a Secret gets an Unknown verdict.")
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	return cfg
}

func main() {
	cfg := parseFlags()
	setupLog := ctrl.Log.WithName("setup")

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: cfg.metricsAddr},
		HealthProbeBindAddress: cfg.probeAddr,
		LeaderElection:         cfg.enableLeader,
		LeaderElectionID:       cfg.leaderID,
		// Pull secrets are read on demand; caching would mean watching every
		// Secret in the cluster.
		Client: client.Options{Cache: &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}}}},
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "add healthz")
		os.Exit(1)
	}

	// Credential chain assembly.
	providers := []registry.CredentialProvider{}
	if cfg.ecrEnabled {
		ecr := registry.NewECRProvider()
		ecr.Region = cfg.ecrRegion
		providers = append(providers, ecr)
	}
	if cfg.gcrEnabled {
		providers = append(providers, registry.NewGCRProvider())
	}
	secretResolver := &controller.ClientSecretResolver{Client: mgr.GetClient()}
	pullSecrets := registry.NewPullSecretProvider(secretResolver)
	for _, ref := range strings.Split(cfg.fallbackPullSecrets, ",") {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		ns, name, ok := strings.Cut(ref, "/")
		if !ok || ns == "" || name == "" {
			setupLog.Error(fmt.Errorf("invalid value %q, want namespace/name", ref), "--fallback-pull-secrets")
			os.Exit(1)
		}
		pullSecrets.Fallback = append(pullSecrets.Fallback, types.NamespacedName{Namespace: ns, Name: name})
	}
	pullSecrets.FallbackGetter = secretResolver
	providers = append(providers, pullSecrets)
	creds := registry.NewChain(providers...)

	// Scanner.
	trivy := scanner.NewTrivyScanner()
	trivy.CacheDir = cfg.trivyCacheDir
	trivy.Offline = cfg.trivyOffline
	trivy.Cooldown = cfg.scanCooldown

	// Ready means scans can actually run: the vulnerability DB is in the
	// cache. It is fetched at startup, retrying until it succeeds.
	if err := mgr.AddReadyzCheck("trivy-db", func(*http.Request) error { return trivy.DBReady() }); err != nil {
		setupLog.Error(err, "add readyz")
		os.Exit(1)
	}
	if err := mgr.Add(everyReplica{func(ctx context.Context) error {
		ensureTrivyDB(ctx, trivy)
		return nil
	}}); err != nil {
		setupLog.Error(err, "add trivy db runnable")
		os.Exit(1)
	}

	// Alerter.
	minSev := heimdallv1alpha1.Severity(cfg.minSeverity)
	alerter := alert.NewSlackAlerter(cfg.slackWebhook, minSev)
	var batcher *alert.Batcher
	slackAlerter, _ := alerter.(*alert.SlackAlerter)
	digestHour, digestMinute, digestOn, err := controller.ParseDigestTime(cfg.digestTime)
	if err != nil {
		setupLog.Error(err, "--digest-time")
		os.Exit(1)
	}
	digestLoc, err := time.LoadLocation(cfg.digestTZ)
	if err != nil {
		setupLog.Error(err, "--digest-timezone")
		os.Exit(1)
	}
	if s, ok := alerter.(*alert.SlackAlerter); ok {
		s.UIBaseURL = cfg.uiBaseURL
		s.SLACritical = cfg.slaCritical
		s.SLAHigh = cfg.slaHigh
		if cfg.batchQuiet > 0 {
			batcher = alert.NewBatcher(s)
			batcher.Quiet = cfg.batchQuiet
			batcher.MaxWait = max(cfg.batchMaxWait, cfg.batchQuiet)
			alerter = batcher
		}
	}

	// False-positive rules.
	fpMode, err := evidence.ParseMode(cfg.falsePositiveMode)
	if err != nil {
		setupLog.Error(err, "--false-positive-mode")
		os.Exit(1)
	}
	var assessor controller.Assessor
	if fpMode != evidence.ModeOff {
		images := &evidence.RegistryImageSource{Platform: v1.Platform{OS: "linux", Architecture: goruntime.GOARCH}}
		if err := images.ResetTempDir(); err != nil {
			setupLog.Error(err, "reset false-positive temp dir; large archives will be reported as not searched")
		}
		eng := &evidence.Engine{
			Rules:            evidence.DefaultRules(),
			Mode:             fpMode,
			Images:           images,
			PlatformRules:    evidence.DefaultPlatformRules(),
			Platforms:        images,
			SecureExecRules:  evidence.DefaultSecureExecRules(),
			SecureExecImages: images,
			ScanPlatform:     images.Platform,
			Pods:             &evidence.PodInspector{Pods: mgr.GetClient(), Objects: mgr.GetAPIReader(), ReadSecrets: cfg.falsePositiveReadSecrets},
			AutoRules:        csvSet(cfg.falsePositiveAutoRules),
			AutoNamespaces:   csvSet(cfg.falsePositiveAutoNamespaces),
			ImageTimeout:     cfg.scanTimeout,
			GoLimits:         evidence.GoLimits{MaxBinaryBytes: int64(cfg.goMaxBinaryMiB) << 20, MaxImageBytes: int64(cfg.goMaxImageMiB) << 20},
		}
		if cfg.falsePositiveGoSymbols {
			rule, err := evidence.DefaultGoSymbolRule()
			if err != nil {
				setupLog.Error(err, "load the embedded Go vulnerability snapshot; the Go symbol rule is off")
			} else {
				eng.GoSymbols, eng.GoBinaries = rule, images
			}
		}
		if cfg.falsePositiveLinkage {
			eng.LinkageRules, eng.LinkageImages = evidence.DefaultLinkageRules(), images
		}
		assessor = eng
	}

	// Pod controller: builds the inventory.
	if !controller.ValidCleanupMode(cfg.legacyCleanup) {
		setupLog.Error(nil, "invalid --legacy-cleanup (want off, dry-run or delete)", "value", cfg.legacyCleanup)
		os.Exit(1)
	}
	if err := (&controller.LegacyCleanup{Client: mgr.GetClient(), Mode: strings.ToLower(cfg.legacyCleanup), IncludeIdle: cfg.legacyIncludeIdle, MaxDelete: cfg.legacyMaxDelete, Reader: mgr.GetAPIReader()}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up LegacyCleanup")
		os.Exit(1)
	}
	if err := (&controller.OwnerBackfill{Client: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up OwnerBackfill")
		os.Exit(1)
	}
	if err := (&controller.PodReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up PodReconciler")
		os.Exit(1)
	}
	if err := (&controller.PodSweep{Reconciler: &controller.PodReconciler{Client: mgr.GetClient(), InventoryNamePrefix: "img-"}}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up PodSweep")
		os.Exit(1)
	}
	if err := (&controller.SupersedeBackfill{Client: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up SupersedeBackfill")
		os.Exit(1)
	}

	// Image scan controller: scans each inventory record.
	scanReconciler := &controller.ImageScanReconciler{
		Client:        mgr.GetClient(),
		Scheme:        mgr.GetScheme(),
		Scanner:       trivy,
		Creds:         creds,
		Alerter:       alerter,
		Interval:      cfg.scanInterval,
		ScanTimeout:   cfg.scanTimeout,
		MaxConcurrent: cfg.scanConcurrency,
		Staleness: staleness.Config{
			DefaultGrace:    cfg.staleAfter,
			MaxGrace:        cfg.maxStaleAfter,
			Multiplier:      cfg.graceMultiplier,
			HistoricalAfter: cfg.historicalAfter,
			SLACritical:     cfg.slaCritical,
			SLAHigh:         cfg.slaHigh,
		},
		StaleScanInterval: cfg.staleScanInterval,
		Assessor:          assessor,
	}
	if err := scanReconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up ImageScanReconciler")
		os.Exit(1)
	}
	if slackAlerter != nil && digestOn {
		if err := mgr.Add(&controller.DigestRunner{
			Client:         mgr.GetClient(),
			Slack:          slackAlerter,
			Hour:           digestHour,
			Minute:         digestMinute,
			Location:       digestLoc,
			Staleness:      scanReconciler.Staleness,
			State:          mgr.GetClient(),
			StateReader:    mgr.GetAPIReader(),
			StateNamespace: operatorNamespace(),
		}); err != nil {
			setupLog.Error(err, "add daily digest")
			os.Exit(1)
		}
	}
	if batcher != nil {
		batcher.OnDelivered = scanReconciler.MarkDelivered
		batcher.OnFailed = scanReconciler.AlertFailed
		batcher.OnSent = scanReconciler.AlertSent
		if err := mgr.Add(batcher); err != nil {
			setupLog.Error(err, "add alert batcher")
			os.Exit(1)
		}
	}

	if err := controller.RegisterInventoryStateMetric(mgr.GetClient()); err != nil {
		setupLog.Error(err, "unable to register inventory state metric")
		os.Exit(1)
	}

	setupLog.Info("starting manager",
		"scanInterval", cfg.scanInterval,
		"scanConcurrency", cfg.scanConcurrency,
		"scanCooldown", cfg.scanCooldown,
		"version", version,
		"ecrEnabled", cfg.ecrEnabled,
		"alertsEnabled", cfg.slackWebhook != "",
		"minSeverity", cfg.minSeverity,
		"falsePositiveMode", fpMode,
		"falsePositiveReadSecrets", cfg.falsePositiveReadSecrets,
	)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "manager exited with error")
		os.Exit(1)
	}
}

// everyReplica runs on standby replicas too: each pod needs the DB to be Ready,
// and a standby that never becomes Ready would stall rollouts under leader
// election.
type everyReplica struct {
	run func(context.Context) error
}

func (r everyReplica) Start(ctx context.Context) error { return r.run(ctx) }
func (everyReplica) NeedLeaderElection() bool          { return false }

// ensureTrivyDB fetches the vulnerability DB, retrying with backoff until it
// succeeds or ctx ends. /readyz stays failing meanwhile.
func ensureTrivyDB(ctx context.Context, trivy *scanner.TrivyScanner) {
	log := ctrl.Log.WithName("trivy-db")
	backoff := 10 * time.Second
	for {
		err := trivy.EnsureDB(ctx)
		if err == nil {
			log.Info("vulnerability DB ready")
			return
		}
		log.Error(err, "vulnerability DB not ready, retrying", "in", backoff.String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Minute {
			backoff *= 2
		}
	}
}

// csvSet parses a comma-separated list into a set.
func csvSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out[v] = true
		}
	}
	return out
}

func envOrDefault(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envTrue(key string) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return false
	}
	switch v {
	case "1", "true", "TRUE", "True", "yes", "YES":
		return true
	}
	return false
}

// operatorNamespace is the namespace Heimdall runs in: POD_NAMESPACE (set by
// the chart), else the service account's namespace, else "heimdall".
func operatorNamespace() string {
	if ns := os.Getenv("POD_NAMESPACE"); ns != "" {
		return ns
	}
	if b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		if ns := strings.TrimSpace(string(b)); ns != "" {
			return ns
		}
	}
	return "heimdall"
}
