package controller

import (
	"context"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

var (
	scansTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "heimdall_scans_total",
		Help: "Image scans by result (success|error).",
	}, []string{"result"})

	scanDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "heimdall_scan_duration_seconds",
		Help:    "Duration of image scans, including vulnerability DB updates.",
		Buckets: []float64{5, 15, 30, 60, 120, 300, 600, 1200},
	})

	staleScansTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "heimdall_stale_scans_total",
		Help: "Scans of images no longer in use (stale) by result (success|error). Not part of heimdall_scans_total.",
	}, []string{"result"})

	alertsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "heimdall_alerts_total",
		Help: "Alert notifications by result (sent|error).",
	}, []string{"result"})

	digestTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "heimdall_digest_total",
		Help: "Daily digest runs by result (sent|skipped|error).",
	}, []string{"result"})

	imageVulnerabilities = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "heimdall_image_vulnerabilities",
		Help: "Vulnerabilities found in the latest scan of each image, by severity.",
	}, []string{"inventory", "image", "severity"})

	imageNotAffected = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "heimdall_image_findings_not_affected",
		Help: "Findings in the latest scan of each image with a NotAffected verdict, by whether it was applied (retired) or only suggested.",
	}, []string{"inventory", "image", "applied"})
)

func init() {
	metrics.Registry.MustRegister(scansTotal, staleScansTotal, scanDuration, alertsTotal, digestTotal, imageVulnerabilities, imageNotAffected)
	// Export every result at 0 from startup. A series that first appears at 1
	// has no increase() in Prometheus, so alerts on the first scan error or
	// failed Slack post would otherwise stay silent.
	for _, result := range []string{"success", "error"} {
		scansTotal.WithLabelValues(result)
		staleScansTotal.WithLabelValues(result)
	}
	for _, result := range []string{"sent", "error"} {
		alertsTotal.WithLabelValues(result)
	}
}

// recordFindings publishes per-severity counts of the actionable findings in
// the inventory's latest scan, and the number with a NotAffected verdict.
func recordFindings(inv *heimdallv1alpha1.ImageInventory, rep *scanner.Report) {
	retired, suggested := countVerdicts(rep.Findings)
	imageNotAffected.WithLabelValues(inv.Name, inv.Spec.ImageRef, "true").Set(float64(retired))
	imageNotAffected.WithLabelValues(inv.Name, inv.Spec.ImageRef, "false").Set(float64(suggested))
	critical, high, medium, low, unknown := scanner.Summarize(scanner.Actionable(rep.Findings))
	for sev, n := range map[scanner.Severity]int{
		scanner.SeverityCritical: critical,
		scanner.SeverityHigh:     high,
		scanner.SeverityMedium:   medium,
		scanner.SeverityLow:      low,
		scanner.SeverityUnknown:  unknown,
	} {
		imageVulnerabilities.WithLabelValues(inv.Name, inv.Spec.ImageRef, string(sev)).Set(float64(n))
	}
}

// forgetFindings removes an inventory's series, e.g. once no pod uses it.
func forgetFindings(inv *heimdallv1alpha1.ImageInventory) {
	imageVulnerabilities.DeletePartialMatch(prometheus.Labels{"inventory": inv.Name})
	imageNotAffected.DeletePartialMatch(prometheus.Labels{"inventory": inv.Name})
}

// countScan counts a scan. Scans of stale images are kept out of
// heimdall_scans_total so unused images cannot trip the scan failure alert.
func countScan(stale bool, result string) {
	if stale {
		staleScansTotal.WithLabelValues(result).Inc()
		return
	}
	scansTotal.WithLabelValues(result).Inc()
}

// recordStatusFindings republishes the severity gauges from the counts stored
// on the inventory, so images that are not scanned this cycle (idle, stale) stay
// visible, including after an operator restart.
func recordStatusFindings(inv *heimdallv1alpha1.ImageInventory) {
	if inv.Status.LastScannedAt == nil || (inv.Status.ScanResult != heimdallv1alpha1.ScanResultClean && inv.Status.ScanResult != heimdallv1alpha1.ScanResultVulnerable) {
		return
	}
	for sev, n := range map[scanner.Severity]int{
		scanner.SeverityCritical: inv.Status.CriticalCount,
		scanner.SeverityHigh:     inv.Status.HighCount,
		scanner.SeverityMedium:   inv.Status.MediumCount,
		scanner.SeverityLow:      inv.Status.LowCount,
	} {
		imageVulnerabilities.WithLabelValues(inv.Name, inv.Spec.ImageRef, string(sev)).Set(float64(n))
	}
	imageNotAffected.WithLabelValues(inv.Name, inv.Spec.ImageRef, "true").Set(float64(inv.Status.NotAffectedCount))
	imageNotAffected.WithLabelValues(inv.Name, inv.Spec.ImageRef, "false").Set(float64(inv.Status.SuggestedNotAffectedCount))
}

// inventoryStateCollector exports heimdall_images, the number of inventory
// records by state, read from the cache at scrape time.
type inventoryStateCollector struct {
	reader client.Reader
	desc   *prometheus.Desc
}

func newInventoryStateCollector(reader client.Reader) *inventoryStateCollector {
	return &inventoryStateCollector{
		reader: reader,
		desc: prometheus.NewDesc("heimdall_images",
			"Image inventory records by state (active|idle|stale|historical).", []string{"state"}, nil),
	}
}

// RegisterInventoryStateMetric registers heimdall_images against reader.
func RegisterInventoryStateMetric(reader client.Reader) error {
	return metrics.Registry.Register(newInventoryStateCollector(reader))
}

// Describe implements prometheus.Collector.
func (c *inventoryStateCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

// Collect implements prometheus.Collector.
func (c *inventoryStateCollector) Collect(ch chan<- prometheus.Metric) {
	var list heimdallv1alpha1.ImageInventoryList
	if err := c.reader.List(context.Background(), &list); err != nil {
		return
	}
	counts := map[string]float64{"active": 0, "idle": 0, "stale": 0, "historical": 0}
	for i := range list.Items {
		st := &list.Items[i].Status
		if st.State == "" {
			continue // not evaluated yet
		}
		if meta.IsStatusConditionTrue(st.Conditions, "Historical") {
			counts["historical"]++
			continue
		}
		counts[strings.ToLower(string(st.State))]++
	}
	for state, n := range counts {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, n, state)
	}
}
