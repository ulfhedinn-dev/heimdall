package ui

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// maxFormBytes bounds a POST body.
const maxFormBytes = 16 << 10

// maxExpiryDays caps how long a decision can last.
const maxExpiryDays = 365

var justifications = []string{
	"component_not_present",
	"vulnerable_code_not_present",
	"vulnerable_code_not_in_execute_path",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist",
}

var decisions = []heimdallv1alpha1.OverrideDecision{
	heimdallv1alpha1.OverrideAccept, heimdallv1alpha1.OverrideReject, heimdallv1alpha1.OverrideNotAffected,
}

// OverrideURL is the link to the decision form for the row.
func (r Row) OverrideURL(d heimdallv1alpha1.OverrideDecision) string {
	q := url.Values{"digest": {r.Digest}, "vuln": {r.VulnID}, "package": {r.Package}, "decision": {string(d)}}
	return "/override?" + q.Encode()
}

// Offers lists the reviews the UI proposes for the row, in the order shown:
// To review offers Confirm and Keep open; To fix offers Dismiss; Dismissed
// offers Keep open. decisionAllowed is the server-side rule and is a little
// wider (Dismiss is also accepted on a To review finding).
func (r Row) Offers() []heimdallv1alpha1.OverrideDecision {
	var want []heimdallv1alpha1.OverrideDecision
	switch r.Status() {
	case StatusToReview:
		want = []heimdallv1alpha1.OverrideDecision{heimdallv1alpha1.OverrideAccept, heimdallv1alpha1.OverrideReject}
	case StatusDismissed:
		want = []heimdallv1alpha1.OverrideDecision{heimdallv1alpha1.OverrideReject}
	default:
		want = []heimdallv1alpha1.OverrideDecision{heimdallv1alpha1.OverrideNotAffected}
	}
	var out []heimdallv1alpha1.OverrideDecision
	for _, d := range want {
		if decisionAllowed(d, r.Verdict) {
			out = append(out, d)
		}
	}
	return out
}

// decisionAllowed encodes what each decision may be applied to. Accept only
// confirms a suggestion; Reject only makes sense against a NotAffected verdict;
// NotAffected is a manual claim, so it may not target an already retired one.
func decisionAllowed(d heimdallv1alpha1.OverrideDecision, verdict string) bool {
	switch d {
	case heimdallv1alpha1.OverrideAccept:
		return verdict == VerdictSuggested
	case heimdallv1alpha1.OverrideReject:
		return verdict == VerdictSuggested || verdict == VerdictRetired
	case heimdallv1alpha1.OverrideNotAffected:
		return verdict != VerdictRetired
	}
	return false
}

// matchingRows returns the image's findings an override on (vuln, package)
// would touch, exactly as the controller matches them.
func (m Model) matchingRows(digest, vuln, pkg string) (ImageView, []Row, bool) {
	for _, v := range m.Images {
		if v.Inv.Spec.ImageDigest != digest {
			continue
		}
		var rows []Row
		for _, r := range v.Rows() {
			if r.VulnID == vuln && r.Package == pkg {
				rows = append(rows, r)
			}
		}
		return v, rows, true
	}
	return ImageView{}, nil, false
}

type overrideForm struct {
	Digest, Vuln, Package, Reason, Justification string
	Decision                                     heimdallv1alpha1.OverrideDecision
	ExpiresInDays                                int
}

func parseOverrideForm(v url.Values) (overrideForm, error) {
	f := overrideForm{
		Digest: v.Get("digest"), Vuln: strings.TrimSpace(v.Get("vuln")), Package: strings.TrimSpace(v.Get("package")),
		Decision: heimdallv1alpha1.OverrideDecision(v.Get("decision")), Justification: v.Get("justification"),
		Reason: strings.TrimSpace(v.Get("reason")),
	}
	if !digestRE.MatchString(f.Digest) {
		return f, errors.New("invalid image digest")
	}
	if f.Vuln == "" || len(f.Vuln) > 128 || f.Package == "" || len(f.Package) > 256 {
		return f, errors.New("vulnerability and package are required (a review covers one package)")
	}
	if !contains(decisions, f.Decision) {
		return f, errors.New("invalid review")
	}
	if f.Decision == heimdallv1alpha1.OverrideNotAffected {
		if !oneOf(f.Justification, justifications...) {
			return f, errors.New("an OpenVEX justification is required to dismiss a finding")
		}
	} else {
		f.Justification = ""
	}
	if n := len([]rune(f.Reason)); n == 0 || n > 1024 {
		return f, errors.New("reason is required (at most 1024 characters)")
	}
	for _, c := range f.Reason {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return f, errors.New("reason contains control characters")
		}
	}
	if s := v.Get("expiresInDays"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > maxExpiryDays {
			return f, fmt.Errorf("expiry must be 0 to %d days", maxExpiryDays)
		}
		f.ExpiresInDays = n
	}
	// Hiding a finding must be temporary: only Reject (which keeps it visible)
	// may be open-ended.
	if f.ExpiresInDays == 0 && f.Decision != heimdallv1alpha1.OverrideReject {
		return f, errors.New("an expiry is required when a review dismisses a finding")
	}
	return f, nil
}

func contains[T comparable](s []T, v T) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Actions holds what the write path needs beyond the read-only Server.
type Actions struct {
	// Writer creates VerdictOverride objects; it needs no other permission.
	Writer client.Writer
	// Recorder emits the audit Event. May be nil in tests.
	Recorder record.EventRecorder
	CSRF     *CSRF
	Log      *slog.Logger
}

func (s *Server) formPage(w http.ResponseWriter, r *http.Request) {
	id, ok := IdentityFrom(r.Context())
	if !ok || s.Actions == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	f := overrideForm{Digest: q.Get("digest"), Vuln: q.Get("vuln"), Package: q.Get("package"), Decision: heimdallv1alpha1.OverrideDecision(q.Get("decision"))}
	if !digestRE.MatchString(f.Digest) || f.Vuln == "" || f.Package == "" || !contains(decisions, f.Decision) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	m, _, ok := s.model(w, r)
	if !ok {
		return
	}
	s.renderForm(w, m, f, id, "", http.StatusOK)
}

func (s *Server) renderForm(w http.ResponseWriter, m Model, f overrideForm, id Identity, msg string, status int) {
	v, rows, found := m.matchingRows(f.Digest, f.Vuln, f.Package)
	if !found || len(rows) == 0 {
		http.Error(w, "no such finding", http.StatusNotFound)
		return
	}
	if !decisionAllowedAll(f.Decision, rows) {
		http.Error(w, fmt.Sprintf("%s does not apply to a finding that is %s", f.Decision.Label(), strings.ToLower(rows[0].StatusLabel())), http.StatusConflict)
		return
	}
	w.WriteHeader(status)
	render(w, "override", map[string]any{
		"Title": f.Decision.Label() + ": " + f.Vuln, "F": f, "Label": f.Decision.Label(), "Effect": reviewEffect(f.Decision), "Rows": rows, "Image": v.Inv.Spec.ImageRef, "Actor": id.String(),
		"CSRF": s.Actions.CSRF.Token(id), "Error": msg, "Justifications": justifications, "MaxDays": maxExpiryDays,
		"NeedsExpiry": f.Decision != heimdallv1alpha1.OverrideReject, "NeedsJustification": f.Decision == heimdallv1alpha1.OverrideNotAffected,
	})
}

// reviewEffect says what a review does, for the form.
func reviewEffect(d heimdallv1alpha1.OverrideDecision) string {
	switch d {
	case heimdallv1alpha1.OverrideAccept:
		return "You agree with the check: the finding is dismissed (left out of alerts and counts) until the review expires."
	case heimdallv1alpha1.OverrideReject:
		return "You overrule the check: the finding stays To fix, whatever the check says, until the review expires."
	case heimdallv1alpha1.OverrideNotAffected:
		return "You mark the finding not affected yourself: it is dismissed (left out of alerts and counts) until the review expires."
	}
	return ""
}

func decisionAllowedAll(d heimdallv1alpha1.OverrideDecision, rows []Row) bool {
	for _, r := range rows {
		if !decisionAllowed(d, r.Verdict) {
			return false
		}
	}
	return true
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	id, ok := IdentityFrom(r.Context())
	if !ok || s.Actions == nil || s.Actions.Writer == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	a := s.Actions
	if err := sameOrigin(r); err != nil {
		a.deny(r, id, err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(ct) != "application/x-www-form-urlencoded" {
		http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := a.CSRF.Check(id, r.PostForm.Get("csrf")); err != nil {
		a.deny(r, id, err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	f, err := parseOverrideForm(r.PostForm)
	if err != nil {
		s.reshow(w, r, id, f, err.Error(), http.StatusBadRequest)
		return
	}
	m, now, ok := s.model(w, r)
	if !ok {
		return
	}
	_, rows, found := m.matchingRows(f.Digest, f.Vuln, f.Package)
	if !found || len(rows) == 0 {
		http.Error(w, "no such finding", http.StatusNotFound)
		return
	}
	if !decisionAllowedAll(f.Decision, rows) {
		s.reshow(w, r, id, f, fmt.Sprintf("%s no longer applies: the finding is now %s", f.Decision.Label(), strings.ToLower(rows[0].StatusLabel())), http.StatusConflict)
		return
	}
	o := &heimdallv1alpha1.VerdictOverride{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "ui-override-"},
		Spec: heimdallv1alpha1.VerdictOverrideSpec{
			ImageDigest: f.Digest, VulnID: f.Vuln, PackageName: f.Package, Decision: f.Decision,
			Justification: f.Justification, Reason: f.Reason,
			Actor: id.String(), // verified identity only; never a form field
		},
	}
	if f.ExpiresInDays > 0 {
		t := metav1.NewTime(now.Add(time.Duration(f.ExpiresInDays) * 24 * time.Hour))
		o.Spec.ExpiresAt = &t
	}
	if err := a.Writer.Create(r.Context(), o); err != nil {
		a.log().Error("create VerdictOverride", "err", err, "actor", id.String())
		http.Error(w, "could not record the review", http.StatusInternalServerError)
		return
	}
	a.audit(r.Context(), o)
	http.Redirect(w, r, "/review-log", http.StatusSeeOther)
}

func (s *Server) reshow(w http.ResponseWriter, r *http.Request, id Identity, f overrideForm, msg string, status int) {
	m, _, ok := s.model(w, r)
	if !ok {
		return
	}
	if !contains(decisions, f.Decision) || !digestRE.MatchString(f.Digest) || f.Vuln == "" || f.Package == "" {
		http.Error(w, msg, status)
		return
	}
	s.renderForm(w, m, f, id, msg, status)
}

func (a *Actions) log() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

func (a *Actions) deny(r *http.Request, id Identity, err error) {
	a.log().Warn("rejected state-changing request", "path", r.URL.Path, "actor", id.String(), "reason", err.Error())
}

// audit writes the log line and the Kubernetes Event; the VerdictOverride
// itself (actor, reason, expiry, creation time) is the durable record.
func (a *Actions) audit(_ context.Context, o *heimdallv1alpha1.VerdictOverride) {
	msg := fmt.Sprintf("%s reviewed %s in %s (%s): %s", o.Spec.Actor, o.Spec.VulnID, o.Spec.PackageName, o.Spec.ImageDigest, o.Spec.Decision.Label())
	a.log().Info("verdict override created", "name", o.Name, "actor", o.Spec.Actor, "decision", o.Spec.Decision,
		"digest", o.Spec.ImageDigest, "vuln", o.Spec.VulnID, "package", o.Spec.PackageName)
	if a.Recorder != nil {
		a.Recorder.Event(o, corev1.EventTypeNormal, "VerdictOverrideCreated", msg)
	}
}

func (s *Server) reviewLog(w http.ResponseWriter, r *http.Request) {
	if s.Ready != nil && !s.Ready() {
		http.Error(w, "cache not synced", http.StatusServiceUnavailable)
		return
	}
	var list heimdallv1alpha1.VerdictOverrideList
	if err := s.Reader.List(r.Context(), &list); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	type row struct {
		heimdallv1alpha1.VerdictOverride
		Expired bool
		Left    string
	}
	var rows []row
	for _, o := range list.Items {
		x := row{VerdictOverride: o}
		if e := o.Spec.ExpiresAt; e != nil {
			x.Expired = !e.After(now())
			if !x.Expired {
				x.Left = e.Sub(now()).Round(time.Hour).String()
			}
		}
		rows = append(rows, x)
	}
	// Newest first, active before expired.
	slices.SortStableFunc(rows, func(a, b row) int {
		if a.Expired != b.Expired {
			if a.Expired {
				return 1
			}
			return -1
		}
		return b.CreationTimestamp.Compare(a.CreationTimestamp.Time)
	})
	if len(rows) > rowLimit {
		rows = rows[:rowLimit]
	}
	render(w, "reviewlog", map[string]any{"Title": "Review log", "Rows": rows})
}
