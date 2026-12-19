// Package scanner defines the pluggable image-vulnerability scanning interface
// used by the Heimdall operator.
package scanner

import (
	"context"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
)

// Severity mirrors the trivy severity classification but is kept local so the
// controller package does not need to import trivy types directly.
type Severity string

// Severity levels, from least to most severe.
const (
	SeverityUnknown  Severity = "UNKNOWN"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Finding is a single scanner-reported vulnerability.
type Finding struct {
	VulnID      string
	Severity    Severity
	PackageName string
	Version     string
	FixedIn     string
	Title       string
	PrimaryURL  string
	Target      string

	// Assessment, when set, is the false-positive verdict for this finding.
	Assessment *Assessment
}

// AssessmentStatus is the outcome of a false-positive rule.
type AssessmentStatus string

// Assessment statuses. Affected means the vulnerable condition could not be
// ruled out; Unknown means part of the evidence could not be inspected.
const (
	AssessmentAffected    AssessmentStatus = "Affected"
	AssessmentNotAffected AssessmentStatus = "NotAffected"
	AssessmentUnknown     AssessmentStatus = "Unknown"
)

// Assessment is a verdict on whether a finding actually affects the image.
type Assessment struct {
	Status AssessmentStatus
	// Applied retires a NotAffected finding (no alert, not counted). When
	// false a NotAffected verdict is only a suggestion.
	Applied       bool
	Justification string
	Rule          string
	RuleVersion   int
	Evidence      []string
	AssessedAt    time.Time
}

// Retired reports whether the finding is retired by an applied NotAffected
// verdict.
func (f Finding) Retired() bool {
	return f.Assessment != nil && f.Assessment.Applied && f.Assessment.Status == AssessmentNotAffected
}

// Suggested reports whether the finding has a NotAffected verdict that is only
// a suggestion.
func (f Finding) Suggested() bool {
	return f.Assessment != nil && !f.Assessment.Applied && f.Assessment.Status == AssessmentNotAffected
}

// Actionable returns the findings that are not retired.
func Actionable(findings []Finding) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if !f.Retired() {
			out = append(out, f)
		}
	}
	return out
}

// Report is the normalized output of a scan.
type Report struct {
	ImageRef       string
	ImageDigest    string
	Scanner        string
	ScannerVersion string
	VulnDBVersion  string
	GeneratedAt    time.Time
	Findings       []Finding
}

// Request parameters for a scan.
type Request struct {
	// ImageRef is the human-readable image reference.
	ImageRef string

	// ImageDigest is the resolved digest (preferred over tag for reproducibility).
	// When set, scanners should pin to this digest.
	ImageDigest string

	// Auth is the authenticator to use when fetching the image.
	Auth authn.Authenticator

	// MinSeverity, when non-empty, instructs scanners to filter findings below
	// this threshold. Scanners may still return all findings; this is a hint.
	MinSeverity Severity

	// IgnoreUnfixed, when true, drops findings that have no known fix version.
	IgnoreUnfixed bool

	// Timeout bounds the scan. Zero means use the scanner's default.
	Timeout time.Duration
}

// Scanner is the pluggable interface implemented by Trivy (and any future
// scanner — Grype, Snyk, etc.) wired into Heimdall.
type Scanner interface {
	// Name returns the scanner identifier (e.g. "trivy").
	Name() string

	// Version returns the running scanner version.
	Version() string

	// Scan performs a single image scan and returns a normalized report.
	Scan(ctx context.Context, req Request) (*Report, error)
}

// SeverityRank orders severities from UNKNOWN (0) to CRITICAL (4).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Summarize counts findings per severity.
func Summarize(findings []Finding) (critical, high, medium, low, unknown int) {
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			critical++
		case SeverityHigh:
			high++
		case SeverityMedium:
			medium++
		case SeverityLow:
			low++
		default:
			unknown++
		}
	}
	return
}
