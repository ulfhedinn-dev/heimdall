package ui

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// Internal classes of a finding's assessment. People never read these words:
// they see a Status (what to do) and a Check result (what Heimdall's
// automatic test found). See docs/terminology.md.
const (
	VerdictNone      = "none"      // no check covers the finding
	VerdictAffected  = "affected"  // a check ran and could not rule it out
	VerdictUnknown   = "unknown"   // check inconclusive: part of the evidence could not be inspected
	VerdictSuggested = "suggested" // check says not affected; waits for a review
	VerdictRetired   = "retired"   // not affected and applied: dismissed
)

// Statuses: every finding has exactly one, and it says what to do.
const (
	StatusToFix     = "to-fix"    // upgrade, or wait for a fix
	StatusToReview  = "to-review" // the check says not affected: confirm or keep open
	StatusDismissed = "dismissed" // not affected; left out of alerts and counts
)

// statusLabels are the words shown for each status.
var statusLabels = map[string]string{StatusToFix: "To fix", StatusToReview: "To review", StatusDismissed: "Dismissed"}

// reviewRule is the Assessment.Rule the operator records when a person's
// review decided the result (the controller's overrideRule).
const reviewRule = "operator-override"

const noGroup = "(none)"

// Row is one finding on one image, joined with its inventory context.
type Row struct {
	ImageRef    string
	Digest      string
	State       string
	SLABreached bool
	Namespaces  []string
	Workloads   []string
	// SupersededBy is the image the same workload runs now, for an Idle or
	// Stale image that was replaced by another version of its repository.
	SupersededBy string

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
	Check       heimdallv1alpha1.AssessmentStatus // empty when no check covers the finding
	Rule        string
	Justif      string
	Evidence    []string
	sevRank     int
	verdictRank int
}

// Fixable reports whether a fixed version is known.
func (r Row) Fixable() bool { return r.FixedIn != "" }

// Status is what to do about the finding: StatusToFix, StatusToReview or
// StatusDismissed.
func (r Row) Status() string { return statusOf(r.Verdict) }

func statusOf(verdict string) string {
	switch verdict {
	case VerdictRetired:
		return StatusDismissed
	case VerdictSuggested:
		return StatusToReview
	}
	return StatusToFix
}

// StatusLabel is the status as people read it.
func (r Row) StatusLabel() string { return statusLabels[r.Status()] }

// NextStep says, in a few words, what to do now.
func (r Row) NextStep() string {
	switch r.Status() {
	case StatusDismissed:
		if r.Reviewed() {
			return "Dismissed by a review. Nothing to do."
		}
		return "Dismissed by the check. Nothing to do."
	case StatusToReview:
		return "The check says not affected. Confirm it, or keep the finding open."
	}
	if r.Fixable() {
		return "Upgrade " + r.Package + " to " + r.FixedIn + "."
	}
	return "No fix yet. Watch for one, or dismiss it if it does not apply."
}

// Reviewed reports whether a person's review, not the check, decided the
// finding's current result.
func (r Row) Reviewed() bool { return r.Rule == reviewRule }

// CheckLabel is the check result as people read it, or "" without a check.
// A finding a review decided shows the review instead.
func (r Row) CheckLabel() string {
	switch {
	case r.Check == "":
		return ""
	case r.Reviewed() && r.Check == heimdallv1alpha1.AssessmentNotAffected:
		return "Dismissed by review"
	case r.Reviewed():
		return "Kept open by review"
	}
	return r.Check.Label()
}

// CheckClass is the CSS class for the check result.
func (r Row) CheckClass() string {
	switch r.Check {
	case heimdallv1alpha1.AssessmentNotAffected:
		return "c-not-affected"
	case heimdallv1alpha1.AssessmentUnknown:
		return "c-inconclusive"
	case heimdallv1alpha1.AssessmentAffected:
		return "c-affected"
	}
	return ""
}

// CheckName is the check (rule) that produced the result, "" for a review.
func (r Row) CheckName() string {
	if r.Reviewed() {
		return ""
	}
	return r.Rule
}

// ImageView is an inventory record with its (latest, non-superseded) report.
type ImageView struct {
	Inv        *heimdallv1alpha1.ImageInventory
	Report     *heimdallv1alpha1.VulnerabilityReport
	Counted    bool
	Namespaces []string
	// Workloads are the top-level owners as "namespace/Kind/name": the ones
	// recorded on the image (kept while it is Idle) and any still running it.
	Workloads []string
	// Owners are the same with when each was first and last seen.
	Owners []OwnerView
	// SupersededBy is the ref of an Active image of the same repository that
	// one of this image's owners runs now. Set only for images that are not
	// Active themselves.
	SupersededBy string
}

// OwnerView is one top-level owner of an image.
type OwnerView struct {
	Key       string // namespace/Kind/name
	FirstSeen *time.Time
	LastSeen  *time.Time
	Inferred  bool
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
		v.Namespaces, v.Workloads, v.Owners = placement(inv)
		// An Active image belongs to the workloads running it now, not to
		// every workload that ever did: that is what supersession and the
		// affected-workload count need. Owners keeps the history.
		if inv.Status.State == heimdallv1alpha1.StateActive && len(inv.Spec.Workloads) > 0 {
			v.Workloads = nil
			for _, w := range inv.Spec.Workloads {
				v.Workloads = append(v.Workloads, ownerKey(w))
			}
			slices.Sort(v.Workloads)
			v.Workloads = slices.Compact(v.Workloads)
		}
		m.Images = append(m.Images, v)
	}
	markSuperseded(m.Images)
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

func ownerKey(w heimdallv1alpha1.WorkloadRef) string {
	return w.Namespace + "/" + w.Kind + "/" + w.Name
}

// placement lists where an image runs or ran. Recorded owners come first: they
// are top-level and survive the image going Idle. Older inventories fall back
// to spec.workloads and lastSeenWorkload, and then to the pods' namespaces.
func placement(inv *heimdallv1alpha1.ImageInventory) (namespaces, workloads []string, owners []OwnerView) {
	seen := map[string]bool{}
	for _, o := range inv.Status.Owners {
		k := ownerKey(o.WorkloadRef)
		if seen[k] {
			continue
		}
		seen[k] = true
		v := OwnerView{Key: k, Inferred: o.Inferred}
		if !o.FirstSeen.IsZero() {
			t := o.FirstSeen.Time
			v.FirstSeen = &t
		}
		if !o.LastSeen.IsZero() {
			t := o.LastSeen.Time
			v.LastSeen = &t
		}
		owners = append(owners, v)
		namespaces = append(namespaces, o.Namespace)
	}
	// Inventories from before owners were recorded: spec.workloads, and
	// lastSeenWorkload only when that is empty (it can lag behind).
	legacy := slices.Clone(inv.Spec.Workloads)
	if len(owners) == 0 && len(legacy) == 0 && inv.Status.LastSeenWorkload != nil {
		legacy = append(legacy, *inv.Status.LastSeenWorkload)
	}
	for _, w := range legacy {
		if k := ownerKey(w); !seen[k] {
			seen[k] = true
			owners = append(owners, OwnerView{Key: k})
			namespaces = append(namespaces, w.Namespace)
		}
	}
	for _, o := range owners {
		workloads = append(workloads, o.Key)
	}
	if len(namespaces) == 0 {
		for _, p := range inv.Spec.Pods {
			namespaces = append(namespaces, p.Namespace)
		}
	}
	slices.Sort(namespaces)
	slices.Sort(workloads)
	return slices.Compact(namespaces), slices.Compact(workloads), owners
}

// markSuperseded flags each Idle or Stale image that one of its owners has
// replaced: an Active image of the same repository runs under the same owner.
func markSuperseded(images []ImageView) {
	type key struct{ repo, owner string }
	active := map[key]string{} // -> image ref, the first in sort order is not needed, any is fine
	for _, v := range images {
		if v.Inv.Status.State != heimdallv1alpha1.StateActive {
			continue
		}
		for _, w := range v.Workloads {
			k := key{v.Inv.Spec.ImageRepository, w}
			if cur, ok := active[k]; !ok || v.Inv.Spec.ImageRef < cur {
				active[k] = v.Inv.Spec.ImageRef
			}
		}
	}
	for i := range images {
		v := &images[i]
		if v.Inv.Status.State == heimdallv1alpha1.StateActive || v.Inv.Spec.ImageRepository == "" {
			continue
		}
		for _, w := range v.Workloads {
			if ref, ok := active[key{v.Inv.Spec.ImageRepository, w}]; ok && ref != "" {
				v.SupersededBy = ref
				break
			}
		}
	}
}

// WorkloadCount is the number of distinct top-level owners in rows.
func WorkloadCount(rows []Row) int {
	seen := map[string]bool{}
	for _, r := range rows {
		for _, w := range r.Workloads {
			seen[w] = true
		}
	}
	return len(seen)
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
			Namespaces: v.Namespaces, Workloads: v.Workloads, SupersededBy: v.SupersededBy,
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
			r.Check, r.Rule, r.Justif, r.Evidence = a.Status, a.Rule, a.Justification, a.Evidence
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
	Verdict  string // internal assessment class, or "" (kept for old links)
	Status   string // StatusToFix, StatusToReview, StatusDismissed, or ""
}

// ParseFilter validates query values against fixed vocabularies.
func ParseFilter(q url.Values) (Filter, bool) {
	f := Filter{
		Severity: strings.ToUpper(q.Get("severity")), Fixable: q.Get("fixable"),
		SLA: q.Get("sla"), State: q.Get("state"), Verdict: q.Get("verdict"), Status: q.Get("status"),
	}
	ok := (f.Severity == "" || sevRank[heimdallv1alpha1.Severity(f.Severity)] > 0) &&
		oneOf(f.Fixable, "", "yes", "no") && oneOf(f.SLA, "", "breached") &&
		oneOf(f.State, "", "Active", "Idle", "Stale") &&
		(f.Verdict == "" || verdictRank[f.Verdict] > 0 || f.Verdict == VerdictRetired) &&
		(f.Status == "" || statusLabels[f.Status] != "")
	return f, ok
}

func oneOf(s string, vals ...string) bool { return slices.Contains(vals, s) }

// Match reports whether the row passes the filter.
func (f Filter) Match(r Row) bool {
	return (f.Severity == "" || r.Severity == f.Severity) &&
		(f.Fixable == "" || (f.Fixable == "yes") == r.Fixable()) &&
		(f.SLA == "" || r.SLABreached) &&
		(f.State == "" || r.State == f.State) &&
		(f.Verdict == "" || r.Verdict == f.Verdict) &&
		(f.Status == "" || r.Status() == f.Status)
}

// Group is a titled run of rows.
type Group struct {
	Key  string
	Rows []Row
	// Note is a second line under the title (e.g. what a fix resolves).
	Note string
}

// GroupRows groups by "fix", "image", "workload", "namespace", or "" (one
// group). A row for an image that runs in several namespaces/workloads
// appears in each of those groups.
func GroupRows(rows []Row, by string) []Group {
	if by == "fix" {
		plan := FixPlan(rows)
		groups := make([]Group, 0, len(plan))
		for _, p := range plan {
			groups = append(groups, Group{Key: p.Action, Rows: p.Rows, Note: p.Summary()})
		}
		return groups
	}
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

// Fix is one action that resolves findings: upgrading a package from one
// version to its fixed version, or, without a fix, a package version that
// has none yet.
type Fix struct {
	Action   string // "Upgrade openssl 3.0.13 → 3.0.15" or "No fix yet: busybox 1.37.0-r31"
	Package  string
	Version  string
	FixedIn  string
	Rows     []Row
	Severity string // the most severe finding
	CVEs     int    // distinct vulnerability IDs
	Images   int    // distinct image digests
	sevRank  int
}

// Summary says what the fix resolves.
func (f Fix) Summary() string {
	return fmt.Sprintf("%s · %s on %s", f.Severity, plural(f.CVEs, "vulnerability", "vulnerabilities"), plural(f.Images, "image", "images"))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// FixPlan groups rows by the upgrade that fixes them. Upgrades come first,
// the most severe and the ones fixing the most vulnerabilities first; then
// the findings without a fix, ordered the same way.
func FixPlan(rows []Row) []Fix {
	idx := map[string]int{}
	var plan []Fix
	for _, r := range rows {
		action := "No fix yet: " + r.Package + " " + r.Version
		if r.Fixable() {
			action = "Upgrade " + r.Package + " " + r.Version + " → " + r.FixedIn
		}
		i, ok := idx[action]
		if !ok {
			i = len(plan)
			idx[action] = i
			plan = append(plan, Fix{Action: action, Package: r.Package, Version: r.Version, FixedIn: r.FixedIn})
		}
		plan[i].Rows = append(plan[i].Rows, r)
		if r.sevRank > plan[i].sevRank {
			plan[i].sevRank, plan[i].Severity = r.sevRank, r.Severity
		}
	}
	for i := range plan {
		cves, images := map[string]bool{}, map[string]bool{}
		for _, r := range plan[i].Rows {
			cves[r.VulnID], images[r.Digest] = true, true
		}
		plan[i].CVEs, plan[i].Images = len(cves), len(images)
	}
	sort.SliceStable(plan, func(i, j int) bool {
		a, b := plan[i], plan[j]
		switch {
		case (a.FixedIn != "") != (b.FixedIn != ""):
			return a.FixedIn != ""
		case a.sevRank != b.sevRank:
			return a.sevRank > b.sevRank
		case a.CVEs != b.CVEs:
			return a.CVEs > b.CVEs
		}
		return a.Action < b.Action
	})
	return plan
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
