package ui

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/app.css
var staticFS embed.FS

// rowLimit bounds one page so a large cluster cannot blow up memory or the browser.
const rowLimit = 1000

var digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

var funcs = template.FuncMap{
	"ts": func(v any) string {
		var t time.Time
		switch x := v.(type) {
		case *time.Time:
			if x == nil {
				return "-"
			}
			t = *x
		case time.Time:
			t = x
		case metav1.Time:
			t = x.Time
		case *metav1.Time:
			if x == nil {
				return "-"
			}
			t = x.Time
		}
		return t.UTC().Format("2006-01-02 15:04Z")
	},
}

var pages = func() map[string]*template.Template {
	m := map[string]*template.Template{}
	for _, p := range []string{"overview", "vulns", "review", "image", "override", "reviewlog"} {
		m[p] = template.Must(template.New(p).Funcs(funcs).ParseFS(templateFS, "templates/base.html", "templates/"+p+".html"))
	}
	return m
}()

func render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages[page].ExecuteTemplate(w, "base", data); err != nil {
		// Headers may be sent already; nothing more to do.
		return
	}
}

func (s *Server) model(w http.ResponseWriter, r *http.Request) (Model, time.Time, bool) {
	if s.Ready != nil && !s.Ready() {
		http.Error(w, "cache not synced", http.StatusServiceUnavailable)
		return Model{}, time.Time{}, false
	}
	var invs heimdallv1alpha1.ImageInventoryList
	var reps heimdallv1alpha1.VulnerabilityReportList
	if err := s.Reader.List(r.Context(), &invs); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return Model{}, time.Time{}, false
	}
	if err := s.Reader.List(r.Context(), &reps); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return Model{}, time.Time{}, false
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	m := BuildModel(invs.Items, reps.Items)
	return m, now(), true
}

// openRows are the findings of counted images that are not retired.
func (m Model) openRows(f Filter) []Row {
	var out []Row
	for _, v := range m.Images {
		if !v.Counted {
			continue
		}
		for _, r := range v.Rows() {
			if r.Verdict != VerdictRetired && f.Match(r) {
				out = append(out, r)
			}
		}
	}
	sortRows(out)
	return out
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	m, now, ok := s.model(w, r)
	if !ok {
		return
	}
	// Idle and Stale images stay out of the list unless asked for: they are
	// counted in the summary, but are not what runs now.
	includeIdle := r.URL.Query().Get("idle") == "1"
	type img struct {
		Digest, Ref, State, Scan                  string
		Crit, High, Med, Low, Dismissed, ToReview int
		SLA                                       bool
		Owners                                    []string
		SupersededBy                              string
	}
	hidden := 0
	var imgs []img
	var invs []heimdallv1alpha1.ImageInventory
	var reps []heimdallv1alpha1.VulnerabilityReport
	for _, v := range m.Images {
		invs = append(invs, *v.Inv)
		if v.Report != nil {
			reps = append(reps, *v.Report)
		}
		if !v.Counted {
			continue
		}
		st := v.Inv.Status
		if st.State != heimdallv1alpha1.StateActive && !includeIdle {
			hidden++
			continue
		}
		imgs = append(imgs, img{v.Inv.Spec.ImageDigest, v.Inv.Spec.ImageRef, string(st.State), string(st.ScanResult),
			st.CriticalCount, st.HighCount, st.MediumCount, st.LowCount, st.NotAffectedCount, st.SuggestedNotAffectedCount,
			st.Exposure != nil && st.Exposure.SLABreached, v.Workloads, v.SupersededBy})
	}
	// The next actions: what to review, and the upgrades that fix the most.
	toFix := m.openRows(Filter{Status: StatusToFix})
	plan := FixPlan(toFix)
	upgrades := 0
	for _, f := range plan {
		if f.FixedIn != "" {
			upgrades++
		}
	}
	top := plan[:min(len(plan), topFixes)]
	breached := m.openRows(Filter{Status: StatusToFix, SLA: "breached"})
	render(w, "overview", map[string]any{"Title": "Overview", "Sum": Summarize(now, invs, reps), "Images": imgs,
		"IncludeIdle": includeIdle, "Hidden": hidden,
		"ToReview": len(m.openRows(Filter{Status: StatusToReview})), "ToFix": len(toFix), "Breached": len(breached),
		"TopFixes": top, "Upgrades": upgrades, "MoreFixes": len(plan) - len(top)})
}

// topFixes is how many upgrades the overview lists.
const topFixes = 10

func (s *Server) vulns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// The page lists what is To fix unless asked for another status ("open"
	// is To fix and To review). Old links filtering by verdict keep working.
	status := q.Get("status")
	switch {
	case status == "open":
		q.Del("status")
	case status == "" && q.Get("verdict") == "":
		status = StatusToFix
		q.Set("status", status)
	}
	f, valid := ParseFilter(q)
	group := q.Get("group")
	if _, set := q["group"]; !set {
		group = "fix"
	}
	if !valid || !oneOf(group, "", "none", "fix", "image", "workload", "namespace") || f.Status == StatusDismissed {
		http.Error(w, "invalid filter", http.StatusBadRequest)
		return
	}
	if group == "none" {
		group = ""
	}
	m, _, ok := s.model(w, r)
	if !ok {
		return
	}
	rows := m.openRows(f)
	total := len(rows)
	if total > rowLimit {
		rows = rows[:rowLimit]
	}
	title := "To fix"
	switch {
	case status == "open":
		title = "Open findings"
	case f.Status == StatusToReview:
		title = "To review"
	case f.Verdict != "":
		title = "Open findings"
	}
	if status == "" {
		status = "open"
	}
	shownGroup := group
	if shownGroup == "" {
		shownGroup = "none"
	}
	render(w, "vulns", map[string]any{
		"Title": title, "F": f, "Status": status, "Group": shownGroup, "Groups": GroupRows(rows, group),
		"Total": total, "Workloads": WorkloadCount(rows), "Truncated": total > rowLimit, "Limit": rowLimit,
		"Opt": map[string][]string{
			"Severity": {"", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}, "Fixable": {"", "yes", "no"},
			"SLA": {"", "breached"}, "State": {"", "Active", "Idle", "Stale"}, "Group": {"fix", "image", "workload", "namespace", "none"},
		},
		"StatusOpt": []option{{StatusToFix, "To fix"}, {StatusToReview, "To review"}, {"open", "To fix and to review"}},
	})
}

// option is a select option with a value and a label.
type option struct{ Value, Label string }

// Tabs of the To review page. The page shows the findings a person should
// look at: what the check says is not affected (to confirm), what the check
// could not decide (inconclusive; still To fix), and what was dismissed.
const (
	tabToReview     = ""
	tabInconclusive = "inconclusive"
	tabDismissed    = "dismissed"
)

var tabVerdict = map[string]string{tabToReview: VerdictSuggested, tabInconclusive: VerdictUnknown, tabDismissed: VerdictRetired}

// oldKinds maps the old /verdicts?kind= values to tabs.
var oldKinds = map[string]string{VerdictSuggested: tabToReview, VerdictUnknown: tabInconclusive, VerdictRetired: tabDismissed}

func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	tab := r.URL.Query().Get("tab")
	if _, ok := tabVerdict[tab]; !ok {
		http.Error(w, "invalid filter", http.StatusBadRequest)
		return
	}
	m, _, ok := s.model(w, r)
	if !ok {
		return
	}
	var all []Row
	n := map[string]int{}
	for _, v := range m.Images {
		if !v.Counted {
			continue
		}
		for _, row := range v.Rows() {
			n[row.Verdict]++
			if row.Verdict == tabVerdict[tab] {
				all = append(all, row)
			}
		}
	}
	total := len(all)
	if total > rowLimit {
		all = all[:rowLimit]
	}
	type tabView struct {
		Tab, Label, Help string
		N                int
		Current          bool
	}
	tabs := []tabView{
		{tabToReview, "To review", "The check says not affected. Confirm to dismiss the finding, or keep it open.", n[VerdictSuggested], false},
		{tabInconclusive, "Inconclusive", "The check could not decide; these stay To fix. The evidence says what blocked it. Dismiss one yourself only if you know it does not apply.", n[VerdictUnknown], false},
		{tabDismissed, "Dismissed", "Not affected: left out of alerts and counts. Keep one open again if the evidence is wrong.", n[VerdictRetired], false},
	}
	var help string
	for i := range tabs {
		if tabs[i].Tab == tab {
			tabs[i].Current, help = true, tabs[i].Help
		}
	}
	render(w, "review", map[string]any{
		"Title": "To review", "Rows": all, "Total": total, "Truncated": total > rowLimit, "Limit": rowLimit,
		"Tabs": tabs, "Help": help,
	})
}

// redirect sends old page URLs to their new names, keeping the query.
func redirect(to string, mapQuery func(q url.Values)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if mapQuery != nil {
			mapQuery(q)
		}
		target := to
		if len(q) > 0 {
			target += "?" + q.Encode()
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	}
}

// oldVerdictsQuery maps /verdicts?kind= to /to-review?tab=. The old "All"
// view (no kind) becomes the To review tab.
func oldVerdictsQuery(q url.Values) {
	kind := q.Get("kind")
	q.Del("kind")
	if tab, ok := oldKinds[kind]; ok && tab != "" {
		q.Set("tab", tab)
	} else if !ok && kind != "" {
		q.Set("tab", kind) // invalid: the new page rejects it
	}
}

func (s *Server) image(w http.ResponseWriter, r *http.Request) {
	d := r.PathValue("digest")
	if !digestRE.MatchString(d) {
		http.NotFound(w, r)
		return
	}
	m, _, ok := s.model(w, r)
	if !ok {
		return
	}
	for _, v := range m.Images {
		if v.Inv.Spec.ImageDigest == d {
			render(w, "image", map[string]any{
				"Title": v.Inv.Spec.ImageRef, "Inv": v.Inv, "Report": v.Report, "Rows": v.Rows(),
				"Namespaces": v.Namespaces, "Workloads": v.Workloads, "Owners": v.Owners, "SupersededBy": v.SupersededBy,
				"SLABreached": v.Inv.Status.Exposure != nil && v.Inv.Status.Exposure.SLABreached,
			})
			return
		}
	}
	http.NotFound(w, r)
}

func staticCSS(w http.ResponseWriter, _ *http.Request) {
	b, _ := fs.ReadFile(staticFS, "static/app.css")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(b)
}
