package alert

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// Limits that keep a message short enough to read in a notification.
const (
	maxGroups        = 8 // fix and no-fix groups shown per message
	maxCVEsPerGroup  = 5 // CVE ids listed on one group line
	maxWorkloadsShow = 3 // workloads named in the header
)

// Target says where a scanned image runs. The alerter uses it to tell the
// reader which workload is affected and when a fix is due.
type Target struct {
	// Workloads are the top-level owners of pods running the image
	// (Deployment, CronJob, StatefulSet ...), most recently seen first.
	Workloads []Workload
	// Namespaces are the namespaces of pods running the image.
	Namespaces []string
	// State is the image's usage state (Active, Idle or Stale). Empty when
	// unknown.
	State string
	// FirstSeen maps FindingKey(vulnID, pkg) to the finding's first
	// detection, which starts its SLA timer. Missing entries mean "now".
	FirstSeen map[string]time.Time
}

// Workload identifies a top-level owner of pods running an image.
type Workload struct {
	Kind      string
	Namespace string
	Name      string
}

// FindingKey is the key used in Target.FirstSeen.
func FindingKey(vulnID, pkg string) string { return vulnID + "|" + pkg }

// format holds what buildPayload needs besides the findings.
type format struct {
	Channel, Username, IconEmoji string
	// UIBaseURL is the Heimdall UI root (e.g. https://heimdall.example.com).
	// Empty means no UI links.
	UIBaseURL string
	// SLACritical and SLAHigh are the fix deadlines for fixable findings.
	// Zero means no deadline is shown.
	SLACritical, SLAHigh time.Duration
	Now                  time.Time
}

// group is one actionable line: a package bump that fixes some CVEs, or a
// set of CVEs in one package version that has no fix yet.
type group struct {
	pkg, version, fixedIn string
	findings              []scanner.Finding
	topRank               int
	deadline              time.Time // earliest SLA deadline; zero if none
	images                []string  // batch messages only: rendered image labels
}

func (g *group) fixable() bool { return g.fixedIn != "" }

func groupFindings(findings []scanner.Finding, t Target, f format) []*group {
	byKey := map[string]*group{}
	var groups []*group
	for _, fd := range findings {
		k := fd.PackageName + "\x00" + fd.Version + "\x00" + fd.FixedIn
		g, ok := byKey[k]
		if !ok {
			g = &group{pkg: fd.PackageName, version: fd.Version, fixedIn: fd.FixedIn}
			byKey[k] = g
			groups = append(groups, g)
		}
		g.findings = append(g.findings, fd)
		if r := scanner.SeverityRank(fd.Severity); r > g.topRank {
			g.topRank = r
		}
		if fd.FixedIn == "" {
			continue
		}
		if d := slaDeadline(fd, t, f); !d.IsZero() && (g.deadline.IsZero() || d.Before(g.deadline)) {
			g.deadline = d
		}
	}
	for _, g := range groups {
		sortFindings(g.findings)
	}
	sortGroups(groups)
	return groups
}

// sortGroups puts fixable groups first (they are what you can act on now),
// then orders by severity, nearest deadline, and package name.
func sortGroups(groups []*group) {
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i], groups[j]
		if a.fixable() != b.fixable() {
			return a.fixable()
		}
		if a.topRank != b.topRank {
			return a.topRank > b.topRank
		}
		if !a.deadline.Equal(b.deadline) {
			if a.deadline.IsZero() || b.deadline.IsZero() {
				return !a.deadline.IsZero()
			}
			return a.deadline.Before(b.deadline)
		}
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		return a.version < b.version
	})
}

func sortFindings(fs []scanner.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := scanner.SeverityRank(fs[i].Severity), scanner.SeverityRank(fs[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return fs[i].VulnID < fs[j].VulnID
	})
}

func slaDeadline(fd scanner.Finding, t Target, f format) time.Time {
	var sla time.Duration
	switch fd.Severity {
	case scanner.SeverityCritical:
		sla = f.SLACritical
	case scanner.SeverityHigh:
		sla = f.SLAHigh
	}
	if sla <= 0 {
		return time.Time{}
	}
	start, ok := t.FirstSeen[FindingKey(fd.VulnID, fd.PackageName)]
	if !ok || start.IsZero() {
		start = f.Now
	}
	return start.Add(sla)
}

func buildPayload(r *scanner.Report, findings []scanner.Finding, t Target, f format) slackPayload {
	if f.Now.IsZero() {
		f.Now = time.Now()
	}
	critical, high, medium, low, _ := scanner.Summarize(findings)
	groups := groupFindings(findings, t, f)
	imageURL := uiImageURL(f.UIBaseURL, r.ImageDigest)

	fixable, noFix := 0, 0
	for _, fd := range findings {
		if fd.FixedIn != "" {
			fixable++
		} else {
			noFix++
		}
	}

	icon := ":large_orange_circle:"
	if critical > 0 {
		icon = ":red_circle:"
	}
	counts := severityCounts(critical, high, medium, low)
	summary := fmt.Sprintf("%d new %s (%s)", len(findings), plural(len(findings), "finding", "findings"), counts)
	split := fmt.Sprintf("%d fixable, %d no fix yet", fixable, noFix)

	// Plain-text fallback, shown in notifications and by clients without
	// Block Kit.
	text := fmt.Sprintf("%s %s: %s; %s", icon, esc(r.ImageRef), summary, split)

	head := fmt.Sprintf("%s *%s*: %s · %s", icon, link(imageURL, r.ImageRef), summary, split)
	if where := describeWhere(t); where != "" {
		head += "\n" + where
	}
	blocks := []block{section(head)}

	shown := groups
	if len(shown) > maxGroups {
		shown = shown[:maxGroups]
	}
	for _, g := range shown {
		blocks = append(blocks, section(describeGroup(g, f)))
	}

	var ctx []string
	if hidden := len(groups) - len(shown); hidden > 0 {
		more := fmt.Sprintf("+%d more %s", hidden, plural(hidden, "package", "packages"))
		if imageURL != "" {
			more = link(imageURL, more+" in Heimdall")
		}
		ctx = append(ctx, more)
	}
	if imageURL != "" {
		ctx = append(ctx, link(imageURL, "Open image in Heimdall"))
	}
	if len(ctx) > 0 {
		blocks = append(blocks, contextBlock(strings.Join(ctx, " · ")))
	}

	return slackPayload{
		Channel:   f.Channel,
		Username:  f.Username,
		IconEmoji: f.IconEmoji,
		Text:      text,
		Blocks:    blocks,
	}
}

func describeGroup(g *group, f format) string {
	var b strings.Builder
	pkg := "`" + esc(g.pkg) + "`"
	if g.fixable() {
		fmt.Fprintf(&b, "*Bump %s %s → %s* · fixes %s", pkg, esc(g.version), esc(g.fixedIn), cveList(g.findings))
		if !g.deadline.IsZero() {
			b.WriteString("\n" + describeDeadline(g.deadline, f.Now))
		}
	} else {
		fmt.Fprintf(&b, "*No fix yet:* %s %s · %s", pkg, esc(g.version), cveList(g.findings))
	}
	suggested := 0
	for _, fd := range g.findings {
		if !fd.Suggested() {
			continue
		}
		suggested++
		if suggested > maxCVEsPerGroup {
			continue
		}
		rule := ""
		if fd.Assessment != nil && fd.Assessment.Rule != "" {
			rule = " (" + esc(fd.Assessment.Rule) + ")"
		}
		fmt.Fprintf(&b, "\n_%s to review: the check says not affected_%s", esc(fd.VulnID), rule)
	}
	if extra := suggested - maxCVEsPerGroup; extra > 0 {
		fmt.Fprintf(&b, "\n_+%d more to review_", extra)
	}
	return b.String()
}

func cveList(fs []scanner.Finding) string {
	var parts []string
	for i, fd := range fs {
		if i == maxCVEsPerGroup {
			parts = append(parts, fmt.Sprintf("+%d more", len(fs)-maxCVEsPerGroup))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", link(safeURL(fd.PrimaryURL), fd.VulnID), fd.Severity))
	}
	return strings.Join(parts, ", ")
}

func describeDeadline(d, now time.Time) string {
	if now.After(d) {
		days := int(now.Sub(d).Hours() / 24)
		if days < 1 {
			return ":rotating_light: *Overdue* (SLA passed today)"
		}
		return fmt.Sprintf(":rotating_light: *Overdue by %d %s*", days, plural(days, "day", "days"))
	}
	layout := "Jan 2"
	if d.UTC().Year() != now.UTC().Year() {
		layout = "Jan 2, 2006"
	}
	return "Fix by " + d.UTC().Format(layout)
}

func describeWhere(t Target) string {
	var parts []string
	ws := t.Workloads
	if len(ws) > maxWorkloadsShow {
		ws = ws[:maxWorkloadsShow]
	}
	for _, w := range ws {
		parts = append(parts, fmt.Sprintf("%s `%s/%s`", esc(w.Kind), esc(w.Namespace), esc(w.Name)))
	}
	if extra := len(t.Workloads) - len(ws); extra > 0 {
		parts = append(parts, fmt.Sprintf("+%d more", extra))
	}
	if len(t.Workloads) == 0 && len(t.Namespaces) > 0 {
		parts = append(parts, "namespace "+esc(strings.Join(t.Namespaces, ", ")))
	}
	switch t.State {
	case "":
	case "Idle":
		parts = append(parts, "Idle (no running pod)")
	case "Stale":
		parts = append(parts, "Stale (not seen recently)")
	default:
		parts = append(parts, esc(t.State))
	}
	return strings.Join(parts, " · ")
}

func severityCounts(critical, high, medium, low int) string {
	var parts []string
	for _, c := range []struct {
		n    int
		name string
	}{{critical, "critical"}, {high, "high"}, {medium, "medium"}, {low, "low"}} {
		if c.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c.n, c.name))
		}
	}
	if len(parts) == 0 {
		return "unknown severity"
	}
	return strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// uiImageURL is the UI's image detail page, or "" without a base URL.
func uiImageURL(base, digest string) string {
	base = strings.TrimRight(safeURL(base), "/")
	if base == "" || digest == "" {
		return ""
	}
	return base + "/images/" + url.PathEscape(digest)
}

// safeURL returns u when it is an absolute http(s) URL that can't break out
// of Slack's <url|text> syntax, and "" otherwise. Advisory URLs come from the
// vulnerability DB, so they are not trusted.
func safeURL(u string) string {
	if u == "" || strings.ContainsAny(u, "<>| \t\r\n") {
		return ""
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return ""
	}
	return u
}

// link renders Slack mrkdwn link syntax, or the escaped label without a URL.
func link(u, label string) string {
	if u == "" {
		return esc(label)
	}
	return "<" + u + "|" + esc(label) + ">"
}

// esc escapes the three characters Slack mrkdwn treats as control characters.
func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// Block Kit subset.
type block struct {
	Type     string   `json:"type"`
	Text     *textEl  `json:"text,omitempty"`
	Elements []textEl `json:"elements,omitempty"`
}

type textEl struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// maxSectionText is Slack's limit for a section's text.
const maxSectionText = 3000

func section(s string) block {
	if len(s) > maxSectionText {
		s = truncateUTF8(s, maxSectionText-1) + "…"
	}
	return block{Type: "section", Text: &textEl{Type: "mrkdwn", Text: s}}
}

func contextBlock(s string) block {
	return block{Type: "context", Elements: []textEl{{Type: "mrkdwn", Text: s}}}
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
