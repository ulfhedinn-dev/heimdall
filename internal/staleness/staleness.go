// Package staleness decides whether an image is still in use. Pods of periodic
// and ephemeral workloads come and go, so "no pod right now" does not mean an
// image is gone: an image is Stale only after it has not been seen for a grace
// window. All functions are pure so the rules can be tested without a cluster.
package staleness

import (
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// OverrideAnnotation lets a workload set its own grace window ("90d", "36h",
// or "never" to keep the image Idle forever).
const OverrideAnnotation = "heimdall.ulfhedinn.dev/stale-after"

// MaxSightings is how many run starts are kept for cadence detection.
const MaxSightings = 8

// minSightingsForCadence is the number of sightings needed to trust a cadence.
const minSightingsForCadence = 3

// State is the usage state of an image.
type State string

// States, matching the ImageInventory API.
const (
	Active State = "Active"
	Idle   State = "Idle"
	Stale  State = "Stale"
)

// Config holds the tunable rules.
type Config struct {
	// DefaultGrace is the grace window when nothing else extends it.
	DefaultGrace time.Duration
	// MaxGrace caps a computed grace window (an explicit override is exempt).
	MaxGrace time.Duration
	// Multiplier scales the owner schedule interval and observed cadence, so
	// one missed run does not make an image Stale.
	Multiplier float64
	// HistoricalAfter is how long an image stays Stale before it is marked
	// historical. The timer restarts whenever the image is seen again.
	HistoricalAfter time.Duration
	// SLACritical and SLAHigh are the CVE-resolution deadlines for findings
	// that have a fix.
	SLACritical time.Duration
	SLAHigh     time.Duration
}

// DefaultConfig returns the defaults used by the operator.
func DefaultConfig() Config {
	return Config{
		DefaultGrace:    30 * 24 * time.Hour,
		MaxGrace:        365 * 24 * time.Hour,
		Multiplier:      2,
		HistoricalAfter: 90 * 24 * time.Hour,
		SLACritical:     7 * 24 * time.Hour,
		SLAHigh:         30 * 24 * time.Hour,
	}
}

// Input is what is known about one image.
type Input struct {
	Now      time.Time
	HasPods  bool
	LastSeen time.Time // zero when unknown
	// Sightings are run start times, oldest first.
	Sightings []time.Time
	// OwnerInterval is the schedule interval of the owning CronJob, if any.
	OwnerInterval time.Duration
	// Override is the raw stale-after annotation value, if any.
	Override string
}

// Result is the evaluated state.
type Result struct {
	State State
	// Grace is the grace window; zero with Never set means unlimited.
	Grace time.Duration
	Never bool
	// StaleSince is when the image became Stale; zero unless State is Stale.
	StaleSince time.Time
}

// StaleAt returns when an Idle image becomes Stale, and false if it never does.
func (r Result) StaleAt(lastSeen time.Time) (time.Time, bool) {
	if r.Never {
		return time.Time{}, false
	}
	return lastSeen.Add(r.Grace), true
}

// Evaluate derives the state of an image from when it was last seen.
func Evaluate(cfg Config, in Input) Result {
	grace, never := Grace(cfg, in)
	res := Result{Grace: grace, Never: never, State: Active}
	if in.HasPods {
		return res
	}
	res.State = Idle
	if never || in.LastSeen.IsZero() {
		return res
	}
	if staleAt := in.LastSeen.Add(grace); !in.Now.Before(staleAt) {
		res.State = Stale
		res.StaleSince = staleAt
	}
	return res
}

// Grace returns the grace window for an image: the longest of the default, the
// owner schedule interval and the observed cadence (the last two scaled by the
// multiplier), capped at MaxGrace. A valid override replaces all of it.
func Grace(cfg Config, in Input) (grace time.Duration, never bool) {
	if d, isNever, ok := ParseOverride(in.Override); ok {
		return d, isNever
	}
	grace = cfg.DefaultGrace
	scale := func(d time.Duration) time.Duration {
		return time.Duration(float64(d) * cfg.Multiplier)
	}
	if g := scale(in.OwnerInterval); g > grace {
		grace = g
	}
	if g := scale(ObservedCadence(in.Sightings)); g > grace {
		grace = g
	}
	if cfg.MaxGrace > 0 && grace > cfg.MaxGrace {
		grace = cfg.MaxGrace
	}
	return grace, false
}

// Bounds for an override. Pod authors control the annotation, so a value that
// would make an image stale at once or effectively never is rejected (use
// "never" to pin an image deliberately).
const (
	minOverride = time.Hour
	maxOverride = 10 * 365 * 24 * time.Hour
)

// ParseOverride parses an override such as "90d", "36h" or "never". ok is
// false for empty, invalid or out-of-range values, which are ignored.
func ParseOverride(s string) (d time.Duration, never, ok bool) {
	s = strings.TrimSpace(strings.ToLower(s))
	switch {
	case s == "":
		return 0, false, false
	case s == "never":
		return 0, true, true
	case strings.HasSuffix(s, "d"):
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		// Also false for NaN and +Inf; compare in days to avoid overflow.
		if err != nil || !(n >= minOverride.Hours()/24 && n <= maxOverride.Hours()/24) {
			return 0, false, false
		}
		return time.Duration(n * float64(24*time.Hour)), false, true
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < minOverride || d > maxOverride {
		return 0, false, false
	}
	return d, false, true
}

// ObservedCadence returns the longest gap between consecutive sightings, or
// zero when there are too few sightings to trust.
func ObservedCadence(sightings []time.Time) time.Duration {
	if len(sightings) < minSightingsForCadence {
		return 0
	}
	var longest time.Duration
	for i := 1; i < len(sightings); i++ {
		if gap := sightings[i].Sub(sightings[i-1]); gap > longest {
			longest = gap
		}
	}
	return longest
}

// AddSighting appends a run start, keeping the newest MaxSightings.
func AddSighting(sightings []time.Time, t time.Time) []time.Time {
	sightings = append(sightings, t)
	if len(sightings) > MaxSightings {
		sightings = sightings[len(sightings)-MaxSightings:]
	}
	return sightings
}

// ScheduleInterval returns the gap between the next two fires of a cron
// schedule (including "@every" and "@daily" forms). A "TZ=" or "CRON_TZ=" prefix
// is accepted. It returns zero for schedules that cannot be parsed.
func ScheduleInterval(schedule string, from time.Time) time.Duration {
	sched, err := cron.ParseStandard(schedule)
	if err != nil {
		return 0
	}
	first := sched.Next(from)
	if first.IsZero() {
		return 0
	}
	second := sched.Next(first)
	if second.IsZero() {
		return 0
	}
	return second.Sub(first)
}

// Finding is the part of a vulnerability finding the SLA needs.
type Finding struct {
	Severity  string // "CRITICAL" or "HIGH" are tracked
	Fixable   bool
	FirstSeen time.Time
}

// Exposure is the SLA position of an image.
type Exposure struct {
	// SLAStartedAt is the first detection of the finding closest to (or past)
	// its deadline. Zero when no fixable CRITICAL/HIGH finding exists.
	SLAStartedAt time.Time
	Breached     bool
}

// Exposures evaluates fixable CRITICAL and HIGH findings against their SLAs.
// SLAStartedAt is taken from the finding with the earliest deadline.
func Exposures(cfg Config, now time.Time, findings []Finding) Exposure {
	var out Exposure
	var earliest time.Time
	for _, f := range findings {
		if !f.Fixable || f.FirstSeen.IsZero() {
			continue
		}
		var sla time.Duration
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL":
			sla = cfg.SLACritical
		case "HIGH":
			sla = cfg.SLAHigh
		default:
			continue
		}
		deadline := f.FirstSeen.Add(sla)
		if earliest.IsZero() || deadline.Before(earliest) {
			earliest = deadline
			out.SLAStartedAt = f.FirstSeen
		}
	}
	out.Breached = !earliest.IsZero() && now.After(earliest)
	return out
}

// Historical reports whether a Stale image should drop out of the exposure
// metrics. It does when:
//   - it breached the SLA but has not been seen since the SLA timer started, so
//     the exposure was never running; or
//   - it has stayed Stale for HistoricalAfter. Being seen again restarts this
//     age-out timer (StaleSince moves), but never the SLA timer.
//
// An image that is not Stale is never historical.
func Historical(cfg Config, now time.Time, res Result, lastSeen time.Time, exp Exposure) bool {
	if res.State != Stale {
		return false
	}
	if exp.Breached && !lastSeen.After(exp.SLAStartedAt) {
		return true
	}
	return !now.Before(res.StaleSince.Add(cfg.HistoricalAfter))
}

// HistoricalAt returns when a Stale image will age out through the
// HistoricalAfter timer.
func HistoricalAt(cfg Config, res Result) time.Time {
	return res.StaleSince.Add(cfg.HistoricalAfter)
}
