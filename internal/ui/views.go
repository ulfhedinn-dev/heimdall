package ui

import (
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// Verdict classes shown in the UI.
const (
	VerdictNone      = "none"      // no rule covers the finding
	VerdictAffected  = "affected"  // a rule ran and could not rule it out
	VerdictUnknown   = "unknown"   // part of the evidence could not be inspected
	VerdictSuggested = "suggested" // NotAffected suggested, still open
	VerdictRetired   = "retired"   // NotAffected applied, finding retired
)

const noGroup = "(none)"

// Row is one finding on one image, joined with its inventory context.
type Row struct {
	ImageRef    string
	Digest      string
	State       string
	SLABreached bool
	Namespaces  []string
	Workloads   []string

	VulnID      string
	Severity    string
	Package     string
	Version     string
	FixedIn     string
	Title       string
	URL         string // only ever http(s); empty otherwise
	Target      string
	FirstSeen   *time.Time
	Verdict     string
	Rule        string
	Justif      string
	Evidence    []string
	sevRank     int
	verdictRank int
}

// Fixable reports whether a fixed version is known.
func (r Row) Fixable() bool { return r.FixedIn != "" }

// ImageView is an inventory record with its (latest, non-superseded) report.
type ImageView struct {
	Inv        *heimdallv1alpha1.ImageInventory
	Report     *heimdallv1alpha1.VulnerabilityReport
	Counted    bool
	Namespaces []string
	Workloads  []string
}

// Model is the joined, read-only view of the cluster used by every page.
type Model struct {
	Images []ImageView // sorted by image ref, then digest
}

var sevRank = map[heimdallv1alpha1.Severity]int{
	heimdallv1alpha1.SeverityCritical: 5, heimdallv1alpha1.SeverityHigh: 4,
	heimdallv1alpha1.SeverityMedium: 3, heimdallv1alpha1.SeverityLow: 2,
	heimdallv1alpha1.SeverityUnknown: 1,
}

var verdictRank = map[string]int{
	VerdictUnknown: 4, VerdictSuggested: 3, VerdictAffected: 2, VerdictNone: 1, VerdictRetired: 0,
}

// BuildModel joins inventories with their newest non-superseded report.
func BuildModel(invs []heimdallv1alpha1.ImageInventory, reports []heimdallv1alpha1.VulnerabilityReport) Model {
	latest := latestReports(reports)
	m := Model{}
	for i := range invs {
		inv := &invs[i]
		v := ImageView{Inv: inv, Report: latest[inv.Spec.ImageDigest], Counted: counts(&inv.Status)}
		v.Namespaces, v.Workloads = placement(inv)
		m.Images = append(m.Images, v)
	}
	sort.SliceStable(m.Images, func(a, b int) bool {
		x, y := m.Images[a].Inv, m.Images[b].Inv
		if x.Spec.ImageRef != y.Spec.ImageRef {
			return x.Spec.ImageRef < y.Spec.ImageRef
		}
		if x.Spec.ImageDigest != y.Spec.ImageDigest {
			return x.Spec.ImageDigest < y.Spec.ImageDigest
		}
		return x.Name < y.Name
	})
	return m
}

func placement(inv *heimdallv1alpha1.ImageInventory) (namespaces, workloads []string) {
	ws := inv.Spec.Workloads
	if len(ws) == 0 && inv.Status.LastSeenWorkload != nil {
		ws = []heimdallv1alpha1.WorkloadRef{*inv.Status.LastSeenWorkload}
	}
	for _, w := range ws {
		namespaces = append(namespaces, w.Namespace)
		workloads = append(workloads, w.Namespace+"/"+w.Kind+"/"+w.Name)
	}
	if len(namespaces) == 0 {
		for _, p := range inv.Spec.Pods {
			namespaces = append(namespaces, p.Namespace)
		}
	}
	slices.Sort(namespaces)
	slices.Sort(workloads)
	return slices.Compact(namespaces), slices.Compact(workloads)
}

// Verdict classifies a finding's assessment.
func Verdict(a *heimdallv1alpha1.Assessment) string {
	switch {
	case a == nil:
		return VerdictNone
	case a.Status == heimdallv1alpha1.AssessmentNotAffected && a.Applied:
		return VerdictRetired
	case a.Status == heimdallv1alpha1.AssessmentNotAffected:
		return VerdictSuggested
	case a.Status == heimdallv1alpha1.AssessmentUnknown:
		return VerdictUnknown
	default:
		return VerdictAffected
	}
}

// Rows returns every finding of the image, most severe first.
func (v ImageView) Rows() []Row {
	if v.Report == nil {
		return nil
	}
	inv := v.Inv
	rows := make([]Row, 0, len(v.Report.Spec.Findings))
	for i := range v.Report.Spec.Findings {
		f := &v.Report.Spec.Findings[i]
		r := Row{
			ImageRef: inv.Spec.ImageRef, Digest: inv.Spec.ImageDigest, State: string(inv.Status.State),
			Namespaces: v.Namespaces, Workloads: v.Workloads,
			VulnID: f.VulnID, Severity: string(f.Severity), Package: f.PackageName, Version: f.Version,
			FixedIn: f.FixedIn, Title: f.Title, URL: safeURL(f.PrimaryURL), Target: f.Target,
			Verdict: Verdict(f.Assessment), sevRank: sevRank[f.Severity],
		}
		r.verdictRank = verdictRank[r.Verdict]
		if inv.Status.Exposure != nil {
			r.SLABreached = inv.Status.Exposure.SLABreached
		}
		if f.FirstSeen != nil {
			t := f.FirstSeen.Time
			r.FirstSeen = &t
		}
		if a := f.Assessment; a != nil {
			r.Rule, r.Justif, r.Evidence = a.Rule, a.Justification, a.Evidence
		}
		rows = append(rows, r)
	}
	sortRows(rows)
	return rows
}

func sortRows(rows []Row) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch {
		case a.sevRank != b.sevRank:
			return a.sevRank > b.sevRank
		case a.VulnID != b.VulnID:
			return a.VulnID < b.VulnID
		case a.ImageRef != b.ImageRef:
			return a.ImageRef < b.ImageRef
		case a.Digest != b.Digest:
			return a.Digest < b.Digest
		}
		return a.Package < b.Package
	})
}

// safeURL keeps only http(s) links; the scanner's URL is untrusted data.
func safeURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.String()
}

// Filter selects findings. Zero value matches everything.
type Filter struct {
	Severity string // CRITICAL..UNKNOWN, or ""
	Fixable  string // "yes", "no", or ""
	SLA      string // "breached", or ""
	State    string // Active, Idle, Stale, or ""
	Verdict  string // verdict class, or ""
}

// ParseFilter validates query values against fixed vocabularies.
func ParseFilter(q url.Values) (Filter, bool) {
	f := Filter{
		Severity: strings.ToUpper(q.Get("severity")), Fixable: q.Get("fixable"),
		SLA: q.Get("sla"), State: q.Get("state"), Verdict: q.Get("verdict"),
	}
	ok := (f.Severity == "" || sevRank[heimdallv1alpha1.Severity(f.Severity)] > 0) &&
		oneOf(f.Fixable, "", "yes", "no") && oneOf(f.SLA, "", "breached") &&
		oneOf(f.State, "", "Active", "Idle", "Stale") &&
		(f.Verdict == "" || verdictRank[f.Verdict] > 0 || f.Verdict == VerdictRetired)
	return f, ok
}

func oneOf(s string, vals ...string) bool { return slices.Contains(vals, s) }

// Match reports whether the row passes the filter.
func (f Filter) Match(r Row) bool {
	return (f.Severity == "" || r.Severity == f.Severity) &&
		(f.Fixable == "" || (f.Fixable == "yes") == r.Fixable()) &&
		(f.SLA == "" || r.SLABreached) &&
		(f.State == "" || r.State == f.State) &&
		(f.Verdict == "" || r.Verdict == f.Verdict)
}

// Group is a titled run of rows.
type Group struct {
	Key  string
	Rows []Row
}

// GroupRows groups by "image", "workload", "namespace", or "" (one group).
// A row for an image that runs in several namespaces/workloads appears in
// each of those groups.
func GroupRows(rows []Row, by string) []Group {
	idx := map[string]int{}
	var groups []Group
	add := func(key string, r Row) {
		i, ok := idx[key]
		if !ok {
			i = len(groups)
			idx[key] = i
			groups = append(groups, Group{Key: key})
		}
		groups[i].Rows = append(groups[i].Rows, r)
	}
	for _, r := range rows {
		switch by {
		case "image":
			add(r.ImageRef+" ("+shortDigest(r.Digest)+")", r)
		case "workload":
			keysOrNone(r.Workloads, func(k string) { add(k, r) })
		case "namespace":
			keysOrNone(r.Namespaces, func(k string) { add(k, r) })
		default:
			add("", r)
		}
	}
	if by == "workload" || by == "namespace" || by == "image" {
		sort.SliceStable(groups, func(i, j int) bool { return groups[i].Key < groups[j].Key })
	}
	return groups
}

func keysOrNone(keys []string, f func(string)) {
	if len(keys) == 0 {
		f(noGroup)
		return
	}
	for _, k := range keys {
		f(k)
	}
}

func shortDigest(d string) string {
	if len(d) > len("sha256:")+12 {
		return d[:len("sha256:")+12]
	}
	return d
}
