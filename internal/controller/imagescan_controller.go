package controller

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/google/go-containerregistry/pkg/authn"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/alert"
	"github.com/ulfhedinn-dev/heimdall/internal/registry"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
	"github.com/ulfhedinn-dev/heimdall/internal/staleness"
)

// ImageScanReconciler reconciles ImageInventory objects by triggering a
// scanner run when the inventory record is stale, writing a VulnerabilityReport
// and updating the inventory's status.
type ImageScanReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Scanner  scanner.Scanner
	Creds    registry.CredentialProvider
	Alerter  alert.Alerter
	Interval time.Duration

	// ScanTimeout bounds a single scan. Zero means 10 minutes.
	ScanTimeout time.Duration

	// MaxConcurrent bounds how many scans run in parallel across the
	// controller workqueue; map to the controller MaxConcurrentReconciles.
	MaxConcurrent int

	// Clock is overridable for tests. Zero means time.Now.
	Clock func() time.Time

	// Staleness holds the grace-window and SLA rules. A zero value means
	// staleness.DefaultConfig.
	Staleness staleness.Config

	// StaleScanInterval is how often an image that is no longer in use is
	// rescanned. Zero means 7 days.
	StaleScanInterval time.Duration

	// Assessor, when set, judges after each scan whether findings actually
	// affect the image (false-positive elimination). Nil disables it.
	Assessor Assessor

	inflight sync.Map // digest -> struct{}
}

// Assessor sets scanner.Finding.Assessment on the findings of a fresh report.
// It must not fail the scan: evidence it cannot gather makes the verdict
// Unknown instead.
type Assessor interface {
	Assess(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report, auth authn.Authenticator)
}

// Reconcile implements reconcile.Reconciler.
func (r *ImageScanReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("inventory", req.Name)

	var inv heimdallv1alpha1.ImageInventory
	if err := r.Get(ctx, req.NamespacedName, &inv); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if inv.Spec.ImageDigest == "" {
		return ctrl.Result{}, nil
	}
	// Without a running pod an image is Idle (seen within its grace window, so
	// it is expected to run again and is scanned as usual) or Stale (scanned
	// rarely and left out of the scan metrics). Historical images only stay as
	// records. A new pod using the digest triggers a reconcile.
	ev, err := r.evaluate(ctx, &inv)
	if err != nil {
		return ctrl.Result{}, err
	}
	if ev.historical {
		forgetFindings(&inv)
		if err := r.clearAlertPending(ctx, &inv); err != nil {
			logger.Error(err, "clear alert-pending annotation")
		}
		return ctrl.Result{}, nil
	}
	stale := ev.res.State == staleness.Stale
	interval := r.Interval
	if stale {
		interval = r.staleScanInterval()
	}
	alertSt := r.alertState(ctx, &inv)
	if !alertSt.due && !r.isDueFor(&inv, interval) {
		recordStatusFindings(&inv)
		requeue := r.requeueAfterFor(&inv, interval)
		if alertSt.pending && alertSt.wait < requeue {
			requeue = alertSt.wait
		}
		return ctrl.Result{RequeueAfter: ev.requeue(requeue)}, nil
	}

	// Avoid duplicate concurrent scans for the same digest.
	if _, loaded := r.inflight.LoadOrStore(inv.Spec.ImageDigest, struct{}{}); loaded {
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}
	defer r.inflight.Delete(inv.Spec.ImageDigest)

	logger.Info("starting scan", "image", inv.Spec.ImageRef, "digest", inv.Spec.ImageDigest)

	// Resolve credentials: when the image is only used by pods that reference
	// imagePullSecrets, build a per-pod secret-aware provider on top of the
	// base chain.
	creds := r.credentialProviderFor(ctx, &inv)
	auth, err := creds.GetCredentials(ctx, inv.Spec.ImageRef)
	if err != nil {
		return r.markError(ctx, &inv, fmt.Errorf("resolve credentials: %w", err))
	}

	timeout := r.ScanTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}

	start := time.Now()
	report, err := r.Scanner.Scan(ctx, scanner.Request{
		ImageRef:    inv.Spec.ImageRef,
		ImageDigest: inv.Spec.ImageDigest,
		Auth:        auth,
		Timeout:     timeout,
	})
	if !stale {
		scanDuration.Observe(time.Since(start).Seconds())
	}
	if err != nil {
		countScan(stale, "error")
		return r.markError(ctx, &inv, err)
	}
	countScan(stale, "success")

	if r.Assessor != nil {
		r.Assessor.Assess(ctx, &inv, report, auth)
	}
	applyOverrides(report.Findings, report.ImageDigest, r.listOverrides(ctx), r.now())
	// A retired finding must be announced again if the verdict is later
	// withdrawn, so the alerter's own deduplication forgets it.
	if f, ok := r.Alerter.(alert.Forgetter); ok {
		for _, finding := range report.Findings {
			if finding.Retired() {
				f.Forget(report.ImageDigest, finding.VulnID, finding.PackageName)
			}
		}
	}

	newFindings, firstSeen, err := r.upsertReport(ctx, &inv, report, stale)
	if err != nil {
		return r.markError(ctx, &inv, fmt.Errorf("persist report: %w", err))
	}

	if err := r.updateInventoryStatus(ctx, &inv, report); err != nil {
		return r.markError(ctx, &inv, fmt.Errorf("update inventory status: %w", err))
	}

	recordFindings(&inv, report)

	// Only findings not present in the previously stored report are sent, so
	// operator restarts and periodic rescans don't repeat old alerts.
	queuer, async := r.Alerter.(alert.Enqueuer)
	switch {
	case async && (len(newFindings) > 0 || queuer.Queued(inv.Spec.ImageDigest)):
		// Batched delivery: the alert is sent with other images' alerts
		// later. The report keeps its alert-pending annotation until the
		// batcher reports delivery (MarkDelivered), so a restart before then
		// re-announces it. An empty set withdraws a queued alert.
		alertReport := *report
		alertReport.Findings = newFindings
		queued, err := queuer.Enqueue(ctx, &alertReport, alertTarget(&inv, firstSeen))
		if err != nil {
			logger.Error(err, "queue alert")
		}
		if queued {
			break
		}
		if err := r.clearAlertPending(ctx, &inv); err != nil {
			logger.Error(err, "clear alert-pending annotation")
		}
	case r.Alerter != nil && len(newFindings) > 0:
		alertReport := *report
		alertReport.Findings = newFindings
		if alertErr := r.Alerter.Notify(ctx, &alertReport, alertTarget(&inv, firstSeen)); alertErr != nil {
			// The report keeps its alert-pending annotation, so a later
			// reconcile retries (with backoff) even though the findings are
			// already stored.
			alertsTotal.WithLabelValues("error").Inc()
			delay := r.recordAlertFailure(ctx, &inv)
			logger.Error(alertErr, "alert dispatch, will retry", "retryIn", delay)
			return ctrl.Result{RequeueAfter: delay}, nil
		}
		alertsTotal.WithLabelValues("sent").Inc()
		fallthrough
	default:
		// Delivered, or nothing left to announce (e.g. the CVEs were fixed
		// while an alert was pending): drop any pending marker.
		if err := r.clearAlertPending(ctx, &inv); err != nil {
			logger.Error(err, "clear alert-pending annotation")
		}
	}

	logger.Info("scan complete", "image", inv.Spec.ImageRef, "findings", len(report.Findings), "new", len(newFindings), "notAffected", len(report.Findings)-len(scanner.Actionable(report.Findings)), "state", ev.res.State)
	return ctrl.Result{RequeueAfter: ev.requeue(interval)}, nil
}

// SetupWithManager wires the reconciler.
func (r *ImageScanReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Interval == 0 {
		r.Interval = time.Hour
	}
	if r.MaxConcurrent <= 0 {
		r.MaxConcurrent = 3
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("image-scanner").
		For(&heimdallv1alpha1.ImageInventory{}).
		WithOptions(controller.Options{MaxConcurrentReconciles: r.MaxConcurrent}).
		Complete(r)
}

func (r *ImageScanReconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *ImageScanReconciler) isDue(inv *heimdallv1alpha1.ImageInventory) bool {
	return r.isDueFor(inv, r.Interval)
}

func (r *ImageScanReconciler) isDueFor(inv *heimdallv1alpha1.ImageInventory, interval time.Duration) bool {
	if inv.Status.LastScannedAt == nil {
		return true
	}
	return r.now().Sub(inv.Status.LastScannedAt.Time) >= interval
}

func (r *ImageScanReconciler) requeueAfter(inv *heimdallv1alpha1.ImageInventory) time.Duration {
	return r.requeueAfterFor(inv, r.Interval)
}

func (r *ImageScanReconciler) requeueAfterFor(inv *heimdallv1alpha1.ImageInventory, interval time.Duration) time.Duration {
	if inv.Status.LastScannedAt == nil {
		return 0
	}
	elapsed := r.now().Sub(inv.Status.LastScannedAt.Time)
	remaining := interval - elapsed
	if remaining < time.Minute {
		return time.Minute
	}
	return remaining
}

// credentialProviderFor returns a provider that layers an imagePullSecrets
// resolver on top of the base chain. It iterates all pods using the image
// and returns a scoped chain for the first pod whose pull secrets yield
// non-anonymous credentials. Falls back to the base chain if none do.
func (r *ImageScanReconciler) credentialProviderFor(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) registry.CredentialProvider {
	if r.Creds == nil {
		return registry.NewChain() // empty chain returns authn.Anonymous safely
	}
	if len(inv.Spec.Pods) == 0 {
		return r.Creds
	}
	chain, ok := r.Creds.(*registry.Chain)
	if !ok {
		return r.Creds
	}
	logger := log.FromContext(ctx)
	for _, pod := range inv.Spec.Pods {
		providers := make([]registry.CredentialProvider, 0, len(chain.Providers))
		for _, p := range chain.Providers {
			if ps, ok2 := p.(*registry.PullSecretProvider); ok2 {
				providers = append(providers, ps.WithPod(pod.Namespace, pod.Name))
				continue
			}
			providers = append(providers, p)
		}
		scopedChain := registry.NewChain(providers...)
		auth, err := scopedChain.GetCredentials(ctx, inv.Spec.ImageRef)
		if err != nil {
			logger.V(1).Info("pod credentials failed, trying next pod", "pod", pod.Name, "namespace", pod.Namespace)
			continue
		}
		if auth != nil && auth != authn.Anonymous {
			return scopedChain
		}
	}
	logger.V(1).Info("no pod pull secrets resolved, using base chain", "inventory", inv.Name)
	return r.Creds
}

// upsertReport writes the VulnerabilityReport for the inventory's digest and
// returns the actionable findings that were not actionable in the previously
// stored report. A finding that was retired as not affected and no longer is
// counts as new, and so does a finding no earlier version of the image in the
// same workload announced (see priorFindings). firstSeen maps findingKey to
// the first detection of findings that were already stored or carried over
// from an earlier version (the SLA start).
func (r *ImageScanReconciler) upsertReport(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report, stale bool) (newFindings []scanner.Finding, firstSeen map[string]time.Time, err error) {
	report := &heimdallv1alpha1.VulnerabilityReport{}
	report.Name = reportNameForDigest(inv.Spec.ImageDigest)
	prior := r.priorFindings(ctx, inv)

	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, report, func() error {
		if err := controllerutil.SetControllerReference(inv, report, r.Scheme); err != nil {
			return err
		}
		if report.Labels == nil {
			report.Labels = map[string]string{}
		}
		report.Labels["heimdall.ulfhedinn.dev/image-inventory"] = inv.Name
		report.Spec.ImageDigest = inv.Spec.ImageDigest
		report.Spec.ImageRef = inv.Spec.ImageRef
		report.Spec.Scanner = rep.Scanner
		report.Spec.ScannerVersion = rep.ScannerVersion
		report.Spec.VulnDBVersion = rep.VulnDBVersion
		// Build a map of existing findings so we can preserve FirstSeen
		// timestamps, and of those that were actionable (not retired) to find
		// what is new to announce.
		existing := make(map[string]*metav1.Time, len(report.Spec.Findings))
		announced := make(map[string]*metav1.Time, len(report.Spec.Findings))
		for i := range report.Spec.Findings {
			f := &report.Spec.Findings[i]
			k := findingKey(f.VulnID, f.PackageName)
			existing[k] = f.FirstSeen
			if f.FirstSeen != nil {
				if firstSeen == nil {
					firstSeen = map[string]time.Time{}
				}
				firstSeen[k] = f.FirstSeen.Time
			}
			// Retired and "likely not affected" findings were not announced:
			// if they become actionable they are announced as new.
			if !apiFindingRetired(f) && !apiFindingSuggested(f) {
				announced[k] = f.FirstSeen
			}
		}
		// Findings this digest has never stored but an earlier version of the
		// image in the same workload already announced are carried over: they
		// are not announced again and keep their first detection, so an
		// upgrade that doesn't fix them doesn't restart their SLA.
		//
		// carried holds every finding an earlier version announced, except
		// those this report itself retired (a withdrawn verdict is announced
		// again). It includes findings carried by an earlier scan of this
		// digest, so a retry after a failed alert doesn't announce them.
		carried := make(map[string]*metav1.Time, len(prior))
		for k, t := range prior {
			if _, stored := existing[k]; stored {
				if _, wasAnnounced := announced[k]; !wasAnnounced {
					continue // retired in this report
				}
				carried[k] = t
				continue // stored: keeps its own firstSeen
			}
			carried[k] = t
			announced[k] = t
			existing[k] = t
			if t != nil {
				if firstSeen == nil {
					firstSeen = map[string]time.Time{}
				}
				firstSeen[k] = t.Time
			}
		}
		// Findings first stored while the image was Stale were not announced
		// (they went to the digest). Once the image is in use again they are.
		deferred := parseDeferred(report.Annotations[staleDeferredAnnotation])
		if !stale && deferred.any() {
			for k := range announced {
				if _, c := carried[k]; !c && deferred.has(k) {
					delete(announced, k)
				}
			}
			delete(report.Annotations, staleDeferredAnnotation)
		}
		if stale {
			// Remember what would have been announced, for later.
			for _, f := range newFindingsSince(immediateFindings(rep.Findings, false), announced) {
				deferred.add(findingKey(f.VulnID, f.PackageName))
			}
			if v := deferred.String(); v != "" {
				if report.Annotations == nil {
					report.Annotations = map[string]string{}
				}
				report.Annotations[staleDeferredAnnotation] = v
			}
		}
		// Only findings that need action now are announced. Those a
		// false-positive rule suggests are not affected, and everything on a
		// Stale image (not in use), go to the daily digest instead.
		actionable := immediateFindings(rep.Findings, stale)
		newFindings = newFindingsSince(actionable, announced)
		if report.Annotations[alertPendingAnnotation] == "true" {
			// An earlier alert was not delivered: announce everything again,
			// except what an earlier version already announced.
			newFindings = newFindingsSince(actionable, carried)
		}
		if r.Alerter != nil && len(newFindings) > 0 {
			if report.Annotations == nil {
				report.Annotations = map[string]string{}
			}
			report.Annotations[alertPendingAnnotation] = "true"
			// Which scan set the marker: a batched delivery of an older scan
			// must not clear the marker of a newer one (MarkDelivered).
			report.Annotations[alertPendingScanAnnotation] = rep.GeneratedAt.UTC().Format(time.RFC3339Nano)
		}
		stored, dropped := capFindings(rep.Findings, maxStoredFindings)
		report.Spec.Findings = toAPIFindings(stored, existing)
		if dropped > 0 {
			if report.Annotations == nil {
				report.Annotations = map[string]string{}
			}
			report.Annotations[truncatedAnnotation] = strconv.Itoa(dropped)
		} else {
			delete(report.Annotations, truncatedAnnotation)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	// Update status subresource.
	critical, high, medium, low, unknown := scanner.Summarize(scanner.Actionable(rep.Findings))
	notAffected, suggested := countVerdicts(rep.Findings)
	report.Status = heimdallv1alpha1.VulnerabilityReportStatus{
		GeneratedAt: &metav1.Time{Time: rep.GeneratedAt},
		Summary: heimdallv1alpha1.SeveritySummary{
			Critical:             critical,
			High:                 high,
			Medium:               medium,
			Low:                  low,
			Unknown:              unknown,
			NotAffected:          notAffected,
			SuggestedNotAffected: suggested,
		},
	}
	return newFindings, firstSeen, r.Status().Update(ctx, report)
}

// MarkDelivered clears the alert-pending marker of the delivered reports.
// The batcher calls it after Slack accepted a batched message. A marker set
// by a newer scan than the one delivered (its findings were queued again, or
// are about to be) is left alone.
func (r *ImageScanReconciler) MarkDelivered(ctx context.Context, delivered []alert.Delivery) {
	logger := log.FromContext(ctx)
	for _, d := range delivered {
		token := d.GeneratedAt.UTC().Format(time.RFC3339Nano)
		err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
			var report heimdallv1alpha1.VulnerabilityReport
			if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(d.Digest)}, &report); err != nil {
				return client.IgnoreNotFound(err)
			}
			if _, ok := report.Annotations[alertPendingAnnotation]; !ok {
				return nil
			}
			if scan, ok := report.Annotations[alertPendingScanAnnotation]; ok && scan != token {
				return nil // a newer scan is pending
			}
			patch := client.MergeFromWithOptions(report.DeepCopy(), client.MergeFromWithOptimisticLock{})
			clearPendingAnnotations(&report)
			return r.Patch(ctx, &report, patch)
		})
		if err != nil {
			logger.Error(err, "clear alert-pending annotation after batched delivery", "digest", d.Digest)
		}
	}
}

// AlertSent counts a batched message Slack accepted.
func (r *ImageScanReconciler) AlertSent() { alertsTotal.WithLabelValues("sent").Inc() }

// AlertFailed records a failed batched post. The batcher retries it.
func (r *ImageScanReconciler) AlertFailed(err error, digests []string) {
	alertsTotal.WithLabelValues("error").Inc()
	log.Log.WithName("alert").Error(err, "batched alert dispatch, will retry", "images", len(digests))
}

// alertPendingAnnotation marks a VulnerabilityReport whose new findings were
// stored but not yet delivered to the alerter.
const alertPendingAnnotation = "heimdall.ulfhedinn.dev/alert-pending"

// staleDeferredAnnotation lists, one findingKey per line, the findings first
// stored while the image was Stale. They were not announced and are when the
// image is in use again. "*" means all stored findings (the list was too
// long).
const staleDeferredAnnotation = "heimdall.ulfhedinn.dev/stale-deferred"

// maxDeferredKeys bounds the staleDeferredAnnotation list.
const maxDeferredKeys = 500

type deferredSet struct {
	all  bool
	keys map[string]bool
}

func parseDeferred(v string) deferredSet {
	d := deferredSet{keys: map[string]bool{}}
	if v == "*" {
		d.all = true
		return d
	}
	for _, k := range strings.Split(v, "\n") {
		if k != "" {
			d.keys[k] = true
		}
	}
	return d
}

func (d deferredSet) any() bool         { return d.all || len(d.keys) > 0 }
func (d deferredSet) has(k string) bool { return d.all || d.keys[k] }
func (d *deferredSet) add(k string)     { d.keys[k] = true }

func (d deferredSet) String() string {
	if d.all || len(d.keys) > maxDeferredKeys {
		return "*"
	}
	keys := make([]string, 0, len(d.keys))
	for k := range d.keys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// alertPendingScanAnnotation records the scan time (RFC 3339) of the report
// that set alertPendingAnnotation.
const alertPendingScanAnnotation = "heimdall.ulfhedinn.dev/alert-pending-scan"

// Bookkeeping for retrying a failed alert with exponential backoff.
const (
	alertAttemptsAnnotation    = "heimdall.ulfhedinn.dev/alert-attempts"
	alertLastAttemptAnnotation = "heimdall.ulfhedinn.dev/alert-last-attempt"
	alertMinBackoff            = time.Minute
	alertMaxBackoff            = time.Hour
)

// alertBackoff is the wait after the given number of failed attempts: 1m, 2m,
// 4m ... capped at 1h.
func alertBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 7 {
		return alertMaxBackoff
	}
	d := alertMinBackoff << (attempts - 1)
	if d > alertMaxBackoff {
		return alertMaxBackoff
	}
	return d
}

type alertState struct {
	pending bool
	due     bool          // pending and its backoff has elapsed
	wait    time.Duration // time until due when pending and not due
}

func (r *ImageScanReconciler) alertState(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) alertState {
	if r.Alerter == nil {
		return alertState{}
	}
	var report heimdallv1alpha1.VulnerabilityReport
	if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(inv.Spec.ImageDigest)}, &report); err != nil {
		return alertState{}
	}
	if report.Annotations[alertPendingAnnotation] != "true" {
		return alertState{}
	}
	if q, ok := r.Alerter.(alert.Enqueuer); ok && q.Queued(inv.Spec.ImageDigest) {
		// Waiting in the batcher: delivery clears the marker. Don't rescan
		// to retry; the batcher retries a failed post itself.
		return alertState{pending: true, wait: alertMinBackoff}
	}
	attempts, _ := strconv.Atoi(report.Annotations[alertAttemptsAnnotation])
	last, err := time.Parse(time.RFC3339, report.Annotations[alertLastAttemptAnnotation])
	if attempts < 1 || err != nil {
		return alertState{pending: true, due: true}
	}
	if remaining := alertBackoff(attempts) - r.now().Sub(last); remaining > 0 {
		return alertState{pending: true, wait: remaining}
	}
	return alertState{pending: true, due: true}
}

// recordAlertFailure bumps the attempt counter on the report and returns the
// delay before the next attempt.
func (r *ImageScanReconciler) recordAlertFailure(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) time.Duration {
	var report heimdallv1alpha1.VulnerabilityReport
	if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(inv.Spec.ImageDigest)}, &report); err != nil {
		return alertMinBackoff
	}
	attempts, _ := strconv.Atoi(report.Annotations[alertAttemptsAnnotation])
	attempts++
	patch := client.MergeFrom(report.DeepCopy())
	if report.Annotations == nil {
		report.Annotations = map[string]string{}
	}
	report.Annotations[alertAttemptsAnnotation] = strconv.Itoa(attempts)
	report.Annotations[alertLastAttemptAnnotation] = r.now().UTC().Format(time.RFC3339)
	_ = r.Patch(ctx, &report, patch)
	return alertBackoff(attempts)
}

func (r *ImageScanReconciler) clearAlertPending(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) error {
	var report heimdallv1alpha1.VulnerabilityReport
	if err := r.Get(ctx, types.NamespacedName{Name: reportNameForDigest(inv.Spec.ImageDigest)}, &report); err != nil {
		return client.IgnoreNotFound(err)
	}
	if _, ok := report.Annotations[alertPendingAnnotation]; !ok {
		return nil
	}
	patch := client.MergeFrom(report.DeepCopy())
	clearPendingAnnotations(&report)
	return r.Patch(ctx, &report, patch)
}

func clearPendingAnnotations(report *heimdallv1alpha1.VulnerabilityReport) {
	delete(report.Annotations, alertPendingAnnotation)
	delete(report.Annotations, alertPendingScanAnnotation)
	delete(report.Annotations, alertAttemptsAnnotation)
	delete(report.Annotations, alertLastAttemptAnnotation)
}

// maxStoredFindings keeps a VulnerabilityReport well below etcd's ~1.5 MiB
// object limit (a finding is roughly 300 bytes). The status summary still
// counts every finding.
const maxStoredFindings = 3000

// truncatedAnnotation records how many lower-severity findings were left out
// of a report because of maxStoredFindings.
const truncatedAnnotation = "heimdall.ulfhedinn.dev/truncated-findings"

// capFindings returns at most limit findings, keeping the most severe, and the
// number dropped.
func capFindings(in []scanner.Finding, limit int) ([]scanner.Finding, int) {
	if len(in) <= limit {
		return in, 0
	}
	sorted := slices.Clone(in)
	slices.SortStableFunc(sorted, func(a, b scanner.Finding) int {
		return scanner.SeverityRank(b.Severity) - scanner.SeverityRank(a.Severity)
	})
	return sorted[:limit], len(in) - limit
}

// findingKey identifies a finding within one image: the same CVE can affect
// several packages.
func findingKey(vulnID, pkg string) string { return vulnID + "|" + pkg }

// countVerdicts returns how many findings are retired as not affected and how
// many only have a suggested NotAffected verdict.
func countVerdicts(findings []scanner.Finding) (retired, suggested int) {
	for _, f := range findings {
		switch {
		case f.Retired():
			retired++
		case f.Suggested():
			suggested++
		}
	}
	return retired, suggested
}

// apiFindingRetired is scanner.Finding.Retired for a stored finding.
func apiFindingRetired(f *heimdallv1alpha1.Finding) bool {
	return f.Assessment != nil && f.Assessment.Applied && f.Assessment.Status == heimdallv1alpha1.AssessmentNotAffected
}

// apiFindingSuggested reports a stored finding with a NotAffected verdict that
// is only a suggestion.
func apiFindingSuggested(f *heimdallv1alpha1.Finding) bool {
	return f.Assessment != nil && !f.Assessment.Applied && f.Assessment.Status == heimdallv1alpha1.AssessmentNotAffected
}

// immediateFindings returns the findings that are alerted as soon as they are
// new: not retired, not suggested as not affected, and not on a Stale image.
func immediateFindings(findings []scanner.Finding, stale bool) []scanner.Finding {
	if stale {
		return nil
	}
	out := make([]scanner.Finding, 0, len(findings))
	for _, f := range findings {
		if !f.Retired() && !f.Suggested() {
			out = append(out, f)
		}
	}
	return out
}

// newFindingsSince returns the findings whose key is not in existing.
func newFindingsSince(findings []scanner.Finding, existing map[string]*metav1.Time) []scanner.Finding {
	var out []scanner.Finding
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		k := findingKey(f.VulnID, f.PackageName)
		if _, ok := existing[k]; ok || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func (r *ImageScanReconciler) updateInventoryStatus(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report) error {
	critical, high, medium, low, _ := scanner.Summarize(scanner.Actionable(rep.Findings))
	notAffected, suggested := countVerdicts(rep.Findings)
	return r.updateStatus(ctx, inv.Name, func(fresh *heimdallv1alpha1.ImageInventory) {
		r.applyScanStatus(fresh, inv.Spec.ImageRef, critical, high, medium, low)
		fresh.Status.NotAffectedCount = notAffected
		fresh.Status.SuggestedNotAffectedCount = suggested
	})
}

// updateStatus re-reads the inventory and applies mutate to its status,
// retrying on write conflicts (the pod reconciler updates the same object).
func (r *ImageScanReconciler) updateStatus(ctx context.Context, name string, mutate func(*heimdallv1alpha1.ImageInventory)) error {
	return retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		fresh := &heimdallv1alpha1.ImageInventory{}
		if err := r.Get(ctx, types.NamespacedName{Name: name}, fresh); err != nil {
			return err
		}
		mutate(fresh)
		return r.Status().Update(ctx, fresh)
	})
}

func (r *ImageScanReconciler) applyScanStatus(fresh *heimdallv1alpha1.ImageInventory, imageRef string, critical, high, medium, low int) {
	fresh.Status.LastScannedAt = &metav1.Time{Time: r.now()}
	fresh.Status.CriticalCount = critical
	fresh.Status.HighCount = high
	fresh.Status.MediumCount = medium
	fresh.Status.LowCount = low
	fresh.Status.LastError = ""
	fresh.Status.ScanResult = heimdallv1alpha1.ScanResultVulnerable
	if critical+high+medium+low == 0 {
		fresh.Status.ScanResult = heimdallv1alpha1.ScanResultClean
	}
	fresh.Status.Conditions = setCondition(fresh.Status.Conditions, metav1.Condition{
		Type:    "Scanned",
		Status:  metav1.ConditionTrue,
		Reason:  "ScanCompleted",
		Message: fmt.Sprintf("scanned %s", imageRef),
	})
}

func (r *ImageScanReconciler) markError(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, scanErr error) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Error(scanErr, "scan failed", "digest", inv.Spec.ImageDigest)

	updateErr := r.updateStatus(ctx, inv.Name, func(fresh *heimdallv1alpha1.ImageInventory) {
		fresh.Status.LastError = truncate(scanErr.Error(), 512)
		fresh.Status.ScanResult = heimdallv1alpha1.ScanResultError
		fresh.Status.LastScannedAt = &metav1.Time{Time: r.now()}
		fresh.Status.Conditions = setCondition(fresh.Status.Conditions, metav1.Condition{
			Type:    "Scanned",
			Status:  metav1.ConditionFalse,
			Reason:  "ScanFailed",
			Message: truncate(scanErr.Error(), 256),
		})
	})
	if updateErr != nil {
		logger.Error(updateErr, "update error status")
		return ctrl.Result{}, updateErr
	}
	// The error is recorded on the inventory; retry on the normal schedule
	// rather than hammering a registry that is failing.
	interval := r.Interval
	if inv.Status.State == heimdallv1alpha1.StateStale {
		interval = r.staleScanInterval()
	}
	return ctrl.Result{RequeueAfter: interval}, nil
}

func reportNameForDigest(digest string) string {
	trimmed := strings.TrimPrefix(digest, "sha256:")
	sum := sha1.Sum([]byte(trimmed))
	return "report-" + hex.EncodeToString(sum[:10])
}

// toAPIFindings converts scanner findings to API findings, preserving FirstSeen
// timestamps for vulnerabilities already present in the report.
func toAPIFindings(in []scanner.Finding, existing map[string]*metav1.Time) []heimdallv1alpha1.Finding {
	now := &metav1.Time{Time: time.Now()}
	out := make([]heimdallv1alpha1.Finding, 0, len(in))
	for _, f := range in {
		firstSeen := now
		if t, ok := existing[findingKey(f.VulnID, f.PackageName)]; ok && t != nil {
			firstSeen = t
		}
		out = append(out, heimdallv1alpha1.Finding{
			VulnID:      f.VulnID,
			Severity:    heimdallv1alpha1.Severity(f.Severity),
			PackageName: f.PackageName,
			Version:     f.Version,
			FixedIn:     f.FixedIn,
			Title:       f.Title,
			PrimaryURL:  f.PrimaryURL,
			Target:      f.Target,
			FirstSeen:   firstSeen,
			Assessment:  toAPIAssessment(f.Assessment),
		})
	}
	return out
}

// maxEvidence bounds the evidence lines stored per assessment (the CRD allows
// 20); each line is truncated to 256 bytes.
const maxEvidence = 20

func toAPIAssessment(a *scanner.Assessment) *heimdallv1alpha1.Assessment {
	if a == nil {
		return nil
	}
	out := &heimdallv1alpha1.Assessment{
		Status:        heimdallv1alpha1.AssessmentStatus(a.Status),
		Applied:       a.Applied,
		Justification: a.Justification,
		Rule:          a.Rule,
		RuleVersion:   a.RuleVersion,
	}
	if !a.AssessedAt.IsZero() {
		out.AssessedAt = &metav1.Time{Time: a.AssessedAt}
	}
	for i, e := range a.Evidence {
		if i == maxEvidence-1 && len(a.Evidence) > maxEvidence {
			out.Evidence = append(out.Evidence, fmt.Sprintf("…and %d more", len(a.Evidence)-i))
			break
		}
		out.Evidence = append(out.Evidence, truncate(e, 256))
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ClientSecretResolver implements registry.PodSecretResolver so a controller client
// can be dropped directly into the credential chain if desired.
type ClientSecretResolver struct{ Client client.Client }

// SecretsForPod implements registry.PodSecretResolver.
func (s *ClientSecretResolver) SecretsForPod(ctx context.Context, namespace, name string) ([]corev1.Secret, error) {
	if s == nil || s.Client == nil {
		return nil, nil
	}
	var pod corev1.Pod
	if err := s.Client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &pod); err != nil {
		return nil, err
	}
	out := make([]corev1.Secret, 0, len(pod.Spec.ImagePullSecrets))
	for _, ref := range pod.Spec.ImagePullSecrets {
		var secret corev1.Secret
		if err := s.Client.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, &secret); err != nil {
			continue
		}
		out = append(out, secret)
	}
	return out, nil
}
