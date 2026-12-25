package ui

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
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
	for _, p := range []string{"overview", "vulns", "verdicts", "image", "override", "overrides"} {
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
		Digest, Ref, State, Scan                 string
		Crit, High, Med, Low, Retired, Suggested int
		SLA                                      bool
		Owners                                   []string
		SupersededBy                             string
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
	render(w, "overview", map[string]any{"Title": "Overview", "Sum": Summarize(now, invs, reps), "Images": imgs,
		"IncludeIdle": includeIdle, "Hidden": hidden})
}

func (s *Server) vulns(w http.ResponseWriter, r *http.Request) {
	f, valid := ParseFilter(r.URL.Query())
	group := r.URL.Query().Get("group")
	if !valid || !oneOf(group, "", "image", "workload", "namespace") {
		http.Error(w, "invalid filter", http.StatusBadRequest)
		return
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
	render(w, "vulns", map[string]any{
		"Title": "Open vulnerabilities", "F": f, "Group": group, "Groups": GroupRows(rows, group),
		"Total": total, "Workloads": WorkloadCount(rows), "Truncated": total > rowLimit, "Limit": rowLimit,
		"Opt": map[string][]string{
			"Severity": {"", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}, "Fixable": {"", "yes", "no"},
			"SLA": {"", "breached"}, "State": {"", "Active", "Idle", "Stale"}, "Group": {"", "image", "workload", "namespace"},
		},
	})
}

func (s *Server) verdicts(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if !oneOf(kind, "", VerdictRetired, VerdictSuggested, VerdictUnknown) {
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
			if row.Verdict == VerdictRetired || row.Verdict == VerdictSuggested || row.Verdict == VerdictUnknown {
				n[row.Verdict]++
				if kind == "" || kind == row.Verdict {
					all = append(all, row)
				}
			}
		}
	}
	// Unknown first (needs attention), then suggested, then retired.
	slices.SortStableFunc(all, func(a, b Row) int { return b.verdictRank - a.verdictRank })
	total := len(all)
	if total > rowLimit {
		all = all[:rowLimit]
	}
	type tab struct {
		Kind, Label string
		N           int
	}
	render(w, "verdicts", map[string]any{
		"Title": "Verdicts", "Rows": all, "Total": total, "Truncated": total > rowLimit, "Limit": rowLimit,
		"Tabs": []tab{{"", "All", n[VerdictRetired] + n[VerdictSuggested] + n[VerdictUnknown]},
			{VerdictUnknown, "Unknown", n[VerdictUnknown]}, {VerdictSuggested, "Suggested", n[VerdictSuggested]}, {VerdictRetired, "Retired", n[VerdictRetired]}},
	})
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
