// Package alert publishes new vulnerability findings to outbound notification
// channels. The initial implementation targets Slack incoming webhooks.
//
// A message leads with what to do: findings are grouped by the package bump
// that fixes them (findings without a fix are listed after), with the
// affected workloads, the SLA deadline and links to the Heimdall UI.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// Alerter publishes an alert for a newly scanned image.
type Alerter interface {
	// Notify sends a notification for the given report. target says where the
	// image runs. Implementations should de-duplicate findings they have
	// already announced for the same digest.
	Notify(ctx context.Context, report *scanner.Report, target Target) error
}

// Forgetter is implemented by alerters that also deduplicate findings
// themselves. Forget drops what they remember about a finding, so that it is
// announced again if it becomes actionable later (for example after a
// not-affected verdict is withdrawn).
type Forgetter interface {
	Forget(digest, vulnID, pkg string)
}

// Noop is an Alerter that discards notifications. Used when no webhook is
// configured.
type Noop struct{}

// Notify implements Alerter.
func (Noop) Notify(context.Context, *scanner.Report, Target) error { return nil }

// notifiedTTL is how long a vuln-id is suppressed after it was alerted.
const notifiedTTL = 7 * 24 * time.Hour

// SlackAlerter posts to a Slack-compatible incoming webhook URL.
//
// It filters findings below MinSeverity and suppresses re-alerts for the same
// digest+vuln+package combination within notifiedTTL (7 days), keeping memory
// bounded.
type SlackAlerter struct {
	WebhookURL  string
	MinSeverity heimdallv1alpha1.Severity
	HTTPClient  *http.Client

	// Channel overrides the default channel. Leave empty to use the webhook's
	// configured destination.
	Channel string

	// Username and IconEmoji override the Slack sender's identity.
	Username  string
	IconEmoji string

	// UIBaseURL is the Heimdall UI root URL used for links. Empty means no
	// links to the UI.
	UIBaseURL string

	// SLACritical and SLAHigh are the fix deadlines shown for fixable
	// findings. Zero hides the deadline.
	SLACritical time.Duration
	SLAHigh     time.Duration

	// Now is overridable for tests. Nil means time.Now.
	Now func() time.Time

	mu         sync.Mutex
	notifiedAt map[string]time.Time // "digest:vulnID|package" -> when last alerted
}

// NewSlackAlerter constructs an alerter. When url is empty, Noop is returned.
func NewSlackAlerter(url string, min heimdallv1alpha1.Severity) Alerter {
	if url == "" {
		return Noop{}
	}
	if min == "" {
		min = heimdallv1alpha1.SeverityHigh
	}
	return &SlackAlerter{
		WebhookURL:  url,
		MinSeverity: min,
		HTTPClient:  &http.Client{Timeout: 10 * time.Second},
		notifiedAt:  map[string]time.Time{},
	}
}

// Notify sends an alert for findings at or above MinSeverity that have not
// been announced for this digest within the last notifiedTTL (7 days).
func (s *SlackAlerter) Notify(ctx context.Context, report *scanner.Report, target Target) error {
	if report == nil {
		return nil
	}
	threshold := scanner.SeverityRank(scannerSeverityFromAPI(s.MinSeverity))
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	// Collect new findings and update the TTL map under the lock.
	var newOnes []scanner.Finding
	s.mu.Lock()
	// Lazy-prune entries older than notifiedTTL to keep memory bounded.
	for k, t := range s.notifiedAt {
		if now.Sub(t) > notifiedTTL {
			delete(s.notifiedAt, k)
		}
	}
	for _, f := range report.Findings {
		if scanner.SeverityRank(f.Severity) < threshold {
			continue
		}
		key := report.ImageDigest + ":" + f.VulnID + "|" + f.PackageName
		if t, ok := s.notifiedAt[key]; ok && now.Sub(t) <= notifiedTTL {
			continue
		}
		newOnes = append(newOnes, f)
	}
	s.mu.Unlock()

	if len(newOnes) == 0 {
		return nil
	}

	payload := buildPayload(report, newOnes, target, format{
		Channel:     s.Channel,
		Username:    s.Username,
		IconEmoji:   s.IconEmoji,
		UIBaseURL:   s.UIBaseURL,
		SLACritical: s.SLACritical,
		SLAHigh:     s.SLAHigh,
		Now:         now,
	})
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal slack payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build slack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("post slack webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned HTTP %d", resp.StatusCode)
	}

	// Only record findings as announced once Slack accepted them, so a failed
	// send is retried instead of being deduplicated away.
	s.mu.Lock()
	for _, f := range newOnes {
		s.notifiedAt[report.ImageDigest+":"+f.VulnID+"|"+f.PackageName] = now
	}
	s.mu.Unlock()
	return nil
}

// Forget implements Forgetter.
func (s *SlackAlerter) Forget(digest, vulnID, pkg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.notifiedAt, digest+":"+vulnID+"|"+pkg)
}

// slackPayload is the subset of the Slack incoming webhook payload used by
// this alerter. Text is the notification fallback; Blocks is the message.
type slackPayload struct {
	Channel   string  `json:"channel,omitempty"`
	Username  string  `json:"username,omitempty"`
	IconEmoji string  `json:"icon_emoji,omitempty"`
	Text      string  `json:"text"`
	Blocks    []block `json:"blocks,omitempty"`
}

func scannerSeverityFromAPI(s heimdallv1alpha1.Severity) scanner.Severity {
	switch s {
	case heimdallv1alpha1.SeverityCritical:
		return scanner.SeverityCritical
	case heimdallv1alpha1.SeverityHigh:
		return scanner.SeverityHigh
	case heimdallv1alpha1.SeverityMedium:
		return scanner.SeverityMedium
	case heimdallv1alpha1.SeverityLow:
		return scanner.SeverityLow
	default:
		return scanner.SeverityUnknown
	}
}
