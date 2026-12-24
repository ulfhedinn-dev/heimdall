package alert

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// maxImagesPerGroup is how many images a batch group names before "+N more".
const maxImagesPerGroup = 3

// batchItem is one image's new findings in a batched message.
type batchItem struct {
	report   *scanner.Report
	findings []scanner.Finding
	target   Target
}

// buildBatchPayload renders the new findings of several images as one
// message. A package bump that fixes the same CVEs in several images is one
// group listing those images. With a single image it is the per-image
// message.
func buildBatchPayload(items []batchItem, f format) slackPayload {
	if len(items) == 1 {
		return buildPayload(items[0].report, items[0].findings, items[0].target, f)
	}
	if f.Now.IsZero() {
		f.Now = time.Now()
	}
	groups, all := groupBatch(items, f)
	total, fixable, noFix := len(all), 0, 0
	for _, fd := range all {
		if fd.FixedIn != "" {
			fixable++
		} else {
			noFix++
		}
	}
	critical, high, medium, low, _ := scanner.Summarize(all)
	icon := ":large_orange_circle:"
	if critical > 0 {
		icon = ":red_circle:"
	}
	summary := fmt.Sprintf("%d new %s in %d images (%s)", total, plural(total, "finding", "findings"), len(items), severityCounts(critical, high, medium, low))
	split := fmt.Sprintf("%d fixable, %d no fix yet", fixable, noFix)
	text := fmt.Sprintf("%s %s; %s", icon, summary, split)
	blocks := []block{section(fmt.Sprintf("%s *%s* · %s", icon, summary, split))}

	shown := groups
	if len(shown) > maxGroups {
		shown = shown[:maxGroups]
	}
	for _, g := range shown {
		blocks = append(blocks, section(describeGroup(g, f)+"\n"+describeImages(g.images)))
	}

	vulnsURL := uiPageURL(f.UIBaseURL, "/vulnerabilities")
	var ctx []string
	if hidden := len(groups) - len(shown); hidden > 0 {
		more := fmt.Sprintf("+%d more %s", hidden, plural(hidden, "package", "packages"))
		if vulnsURL != "" {
			more = link(vulnsURL, more+" in Heimdall")
		}
		ctx = append(ctx, more)
	}
	if vulnsURL != "" {
		ctx = append(ctx, link(vulnsURL, "Open vulnerabilities in Heimdall"))
	}
	if len(ctx) > 0 {
		blocks = append(blocks, contextBlock(strings.Join(ctx, " · ")))
	}
	return slackPayload{Channel: f.Channel, Username: f.Username, IconEmoji: f.IconEmoji, Text: text, Blocks: blocks}
}

// groupBatch groups the findings of several images by package bump, naming
// the images in each group, and returns the groups in display order with
// every finding.
func groupBatch(items []batchItem, f format) ([]*group, []scanner.Finding) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].report.ImageRef < items[j].report.ImageRef })

	type cveState struct {
		finding   scanner.Finding
		suggested bool // suggested not affected in every image
	}
	byKey := map[string]*group{}
	cves := map[*group]map[string]*cveState{}
	imgSeen := map[*group]map[string]bool{}
	var groups []*group
	var all []scanner.Finding
	for _, it := range items {
		label := imageLabel(it, f)
		for _, fd := range it.findings {
			all = append(all, fd)
			k := fd.PackageName + "\x00" + fd.Version + "\x00" + fd.FixedIn
			g, ok := byKey[k]
			if !ok {
				g = &group{pkg: fd.PackageName, version: fd.Version, fixedIn: fd.FixedIn}
				byKey[k] = g
				cves[g] = map[string]*cveState{}
				imgSeen[g] = map[string]bool{}
				groups = append(groups, g)
			}
			if !imgSeen[g][it.report.ImageDigest] {
				imgSeen[g][it.report.ImageDigest] = true
				g.images = append(g.images, label)
			}
			if c, ok := cves[g][fd.VulnID]; ok {
				c.suggested = c.suggested && fd.Suggested()
				if scanner.SeverityRank(fd.Severity) > scanner.SeverityRank(c.finding.Severity) {
					c.finding.Severity = fd.Severity
				}
			} else {
				cves[g][fd.VulnID] = &cveState{finding: fd, suggested: fd.Suggested()}
			}
			if r := scanner.SeverityRank(fd.Severity); r > g.topRank {
				g.topRank = r
			}
			if fd.FixedIn != "" {
				if d := slaDeadline(fd, it.target, f); !d.IsZero() && (g.deadline.IsZero() || d.Before(g.deadline)) {
					g.deadline = d
				}
			}
		}
	}
	for _, g := range groups {
		for _, c := range cves[g] {
			fd := c.finding
			if !c.suggested {
				fd.Assessment = nil // not likely-not-affected everywhere: don't mark it
			}
			g.findings = append(g.findings, fd)
		}
		sortFindings(g.findings)
	}
	sortGroups(groups)

	return groups, all
}

// imageLabel names an image by where it runs, linked to its UI page:
// "Deployment `web/api` (nginx:1.27)", or the image ref alone.
func imageLabel(it batchItem, f format) string {
	ref := link(uiImageURL(f.UIBaseURL, it.report.ImageDigest), it.report.ImageRef)
	label := ref
	if len(it.target.Workloads) > 0 {
		w := it.target.Workloads[0]
		label = fmt.Sprintf("%s `%s/%s` (%s)", esc(w.Kind), esc(w.Namespace), esc(w.Name), ref)
		if extra := len(it.target.Workloads) - 1; extra > 0 {
			label += fmt.Sprintf(" +%d more", extra)
		}
	}
	switch it.target.State {
	case "Idle", "Stale":
		label += " · " + esc(it.target.State)
	}
	return label
}

func describeImages(images []string) string {
	shown := images
	if len(shown) > maxImagesPerGroup {
		shown = shown[:maxImagesPerGroup]
	}
	s := "in " + strings.Join(shown, ", ")
	if extra := len(images) - len(shown); extra > 0 {
		s += fmt.Sprintf(" and %d more %s", extra, plural(extra, "image", "images"))
	}
	return s
}

// uiPageURL is a UI page under the base URL, or "" without one.
func uiPageURL(base, path string) string {
	base = strings.TrimRight(safeURL(base), "/")
	if base == "" {
		return ""
	}
	return base + path
}
