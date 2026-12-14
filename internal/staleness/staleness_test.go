package staleness

import (
	"testing"
	"time"
)

const day = 24 * time.Hour

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestGrace(t *testing.T) {
	cfg := DefaultConfig()
	weekly := []time.Time{t0, t0.Add(7 * day), t0.Add(14 * day)}
	quarterly := []time.Time{t0, t0.Add(90 * day), t0.Add(180 * day)}
	tests := []struct {
		name  string
		in    Input
		want  time.Duration
		never bool
	}{
		{"default", Input{}, 30 * day, false},
		{"weekly cadence stays at default", Input{Sightings: weekly}, 30 * day, false},
		{"quarterly cadence extends", Input{Sightings: quarterly}, 180 * day, false},
		{"too few sightings ignored", Input{Sightings: quarterly[:2]}, 30 * day, false},
		{"daily cron stays at default", Input{OwnerInterval: day}, 30 * day, false},
		{"monthly cron extends", Input{OwnerInterval: 31 * day}, 62 * day, false},
		{"longest input wins", Input{OwnerInterval: 31 * day, Sightings: quarterly}, 180 * day, false},
		{"cap applies to computed", Input{OwnerInterval: 400 * day}, 365 * day, false},
		{"override replaces computed", Input{OwnerInterval: 31 * day, Override: "90d"}, 90 * day, false},
		{"override may exceed the cap", Input{Override: "500d"}, 500 * day, false},
		{"override may shorten", Input{Sightings: quarterly, Override: "36h"}, 36 * time.Hour, false},
		{"never", Input{Override: "never"}, 0, true},
		{"invalid override ignored", Input{Override: "soon"}, 30 * day, false},
		{"negative override ignored", Input{Override: "-3d"}, 30 * day, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, never := Grace(cfg, tt.in)
			if got != tt.want || never != tt.never {
				t.Fatalf("Grace = %v, never=%v; want %v, never=%v", got, never, tt.want, tt.never)
			}
		})
	}
}

func TestEvaluate(t *testing.T) {
	cfg := DefaultConfig()
	seen := t0
	tests := []struct {
		name      string
		in        Input
		state     State
		staleSnce time.Time
	}{
		{"pods running", Input{Now: t0.Add(400 * day), HasPods: true, LastSeen: seen}, Active, time.Time{}},
		{"pods gone, inside grace", Input{Now: t0.Add(29 * day), LastSeen: seen}, Idle, time.Time{}},
		{"exactly at grace", Input{Now: t0.Add(30 * day), LastSeen: seen}, Stale, t0.Add(30 * day)},
		{"past grace", Input{Now: t0.Add(45 * day), LastSeen: seen}, Stale, t0.Add(30 * day)},
		{"monthly cron idle at 45d", Input{Now: t0.Add(45 * day), LastSeen: seen, OwnerInterval: 31 * day}, Idle, time.Time{}},
		{"never stays idle", Input{Now: t0.Add(900 * day), LastSeen: seen, Override: "never"}, Idle, time.Time{}},
		{"unknown lastSeen is idle, not stale", Input{Now: t0}, Idle, time.Time{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(cfg, tt.in)
			if got.State != tt.state || !got.StaleSince.Equal(tt.staleSnce) {
				t.Fatalf("Evaluate = %s since %v; want %s since %v", got.State, got.StaleSince, tt.state, tt.staleSnce)
			}
		})
	}
}

func TestObservedCadenceAndSightings(t *testing.T) {
	if got := ObservedCadence([]time.Time{t0, t0.Add(day), t0.Add(10 * day)}); got != 9*day {
		t.Fatalf("cadence = %v, want the longest gap (9d)", got)
	}
	var s []time.Time
	for i := 0; i < MaxSightings+3; i++ {
		s = AddSighting(s, t0.Add(time.Duration(i)*day))
	}
	if len(s) != MaxSightings || !s[0].Equal(t0.Add(3*day)) {
		t.Fatalf("ring kept %d sightings starting %v", len(s), s[0])
	}
}

func TestScheduleInterval(t *testing.T) {
	tests := map[string]time.Duration{
		"*/5 * * * *":           5 * time.Minute,
		"0 3 * * *":             day,
		"0 0 * * 0":             7 * day,
		"@daily":                day,
		"@every 6h":             6 * time.Hour,
		"CRON_TZ=UTC 0 0 1 * *": 31 * day, // from 2026-12-01 the next two fires are Jan 1 and Feb 1
		"not a schedule":        0,
	}
	for sched, want := range tests {
		if got := ScheduleInterval(sched, t0); got != want {
			t.Errorf("ScheduleInterval(%q) = %v, want %v", sched, got, want)
		}
	}
}

func TestExposures(t *testing.T) {
	cfg := DefaultConfig()
	now := t0.Add(100 * day)
	f := func(sev string, fixable bool, age time.Duration) Finding {
		return Finding{Severity: sev, Fixable: fixable, FirstSeen: now.Add(-age)}
	}
	tests := []struct {
		name     string
		findings []Finding
		breached bool
		started  time.Time
	}{
		{"none", nil, false, time.Time{}},
		{"unfixable critical ignored", []Finding{f("CRITICAL", false, 60*day)}, false, time.Time{}},
		{"medium ignored", []Finding{f("MEDIUM", true, 60*day)}, false, time.Time{}},
		{"critical within SLA", []Finding{f("CRITICAL", true, 6*day)}, false, now.Add(-6 * day)},
		{"critical past SLA", []Finding{f("CRITICAL", true, 8*day)}, true, now.Add(-8 * day)},
		{"high within SLA", []Finding{f("HIGH", true, 20*day)}, false, now.Add(-20 * day)},
		{"high past SLA", []Finding{f("HIGH", true, 31*day)}, true, now.Add(-31 * day)},
		{"earliest deadline wins", []Finding{f("HIGH", true, 25*day), f("CRITICAL", true, 6*day)}, false, now.Add(-6 * day)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Exposures(cfg, now, tt.findings)
			if got.Breached != tt.breached || !got.SLAStartedAt.Equal(tt.started) {
				t.Fatalf("Exposures = %+v, want breached=%v started=%v", got, tt.breached, tt.started)
			}
		})
	}
}

func TestHistorical(t *testing.T) {
	cfg := DefaultConfig()
	stale := func(since time.Time) Result { return Result{State: Stale, StaleSince: since} }
	lastSeen := t0
	staleSince := t0.Add(30 * day)
	tests := []struct {
		name string
		now  time.Time
		res  Result
		seen time.Time
		exp  Exposure
		want bool
	}{
		{"not stale is never historical", t0.Add(900 * day), Result{State: Idle}, lastSeen, Exposure{Breached: true, SLAStartedAt: t0.Add(day)}, false},
		{"fresh stale, no breach", staleSince.Add(day), stale(staleSince), lastSeen, Exposure{}, false},
		{"breached, never seen since timer start", staleSince.Add(day), stale(staleSince), lastSeen, Exposure{Breached: true, SLAStartedAt: t0.Add(10 * day)}, true},
		{"breached, seen after timer start, still within age-out", staleSince.Add(89 * day), stale(staleSince), lastSeen, Exposure{Breached: true, SLAStartedAt: t0.Add(-10 * day)}, false},
		{"breached, seen after timer start, aged out", staleSince.Add(90 * day), stale(staleSince), lastSeen, Exposure{Breached: true, SLAStartedAt: t0.Add(-10 * day)}, true},
		{"no breach ages out", staleSince.Add(90 * day), stale(staleSince), lastSeen, Exposure{}, true},
		{"seen again restarts the age-out timer", t0.Add(200 * day), stale(t0.Add(180 * day)), t0.Add(150 * day), Exposure{Breached: true, SLAStartedAt: t0}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Historical(cfg, tt.now, tt.res, tt.seen, tt.exp); got != tt.want {
				t.Fatalf("Historical = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseOverrideRejectsHostileValues(t *testing.T) {
	for _, in := range []string{"nand", "infd", "-infd", "1e300d", "99999999999d", "0d", "-1d", "0.01d", "30m", "99999h", "soon", "", "d"} {
		if d, never, ok := ParseOverride(in); ok {
			t.Errorf("ParseOverride(%q) = %v, never=%v, ok; want rejected", in, d, never)
		}
	}
	for in, want := range map[string]time.Duration{"1h": time.Hour, "90d": 90 * day, "1.5d": 36 * time.Hour, "36H": 36 * time.Hour, "3650d": 3650 * day} {
		if d, never, ok := ParseOverride(in); !ok || never || d != want {
			t.Errorf("ParseOverride(%q) = %v, never=%v, ok=%v; want %v", in, d, never, ok, want)
		}
	}
	if _, never, ok := ParseOverride("Never"); !ok || !never {
		t.Error(`"Never" should pin the image`)
	}
}
