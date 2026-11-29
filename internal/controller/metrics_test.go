package controller

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Alerts on the counters use increase(), which can't see a series that first
// appears at 1, so every result must be exported from startup.
func TestCounterResultsExportedFromStartup(t *testing.T) {
	if n := testutil.CollectAndCount(scansTotal); n < 2 {
		t.Errorf("heimdall_scans_total has %d series, want success and error from startup", n)
	}
	if n := testutil.CollectAndCount(alertsTotal); n < 2 {
		t.Errorf("heimdall_alerts_total has %d series, want sent and error from startup", n)
	}
}
