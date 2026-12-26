package alert

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// maxDigestGroups is how many package groups each digest section shows.
const maxDigestGroups = 4

// DigestImage is one image's findings for a digest section.
type DigestImage struct {
	Report   *scanner.Report // ImageRef and ImageDigest identify the image
	Findings []scanner.Finding
	Target   Target // FirstSeen gives the SLA start of each finding
}

// Digest is the content of the daily digest. Each section lists images with
// the findings that belong in it.
type Digest struct {
	// Overdue: fixable findings past their SLA deadline, on images in use.
	Overdue []DigestImage
	// DueSoon: fixable findings whose SLA deadline is within the warning
	// window.
	DueSoon []DigestImage
	// LikelyNotAffected: findings first seen since the last digest that a
	// false-positive rule suggests are not affected. They are not alerted
	// immediately.
	LikelyNotAffected []DigestImage
	// Stale: findings first seen since the last digest on images that are
	// no longer in use. They are not alerted immediately.
	Stale []DigestImage

	// Totals over images in use (Active or Idle). Likely-not-affected
	// findings are counted separately, not as fixable or no fix.
	OpenFixable, OpenNoFix, OpenLikelyNotAffected, Images int
	// Window is the period the "new" sections cover, for the header.
	Window time.Duration
}

// Empty reports whether the digest has nothing to act on. Totals alone don't
// warrant a message.
func (d Digest) Empty() bool {
	return len(d.Overdue) == 0 && len(d.DueSoon) == 0 && len(d.LikelyNotAffected) == 0 && len(d.Stale) == 0
}

// SendDigest posts the digest unless it is empty. It reports whether a
// message was sent.
func (s *SlackAlerter) SendDigest(ctx context.Context, d Digest) (bool, error) {
	if d.Empty() {
		return false, nil
	}
	return true, s.post(ctx, buildDigestPayload(d, s.format(s.now())))
}

// AtOrAbove reports whether sev meets the alerter's minimum severity.
func (s *SlackAlerter) AtOrAbove(sev scanner.Severity) bool {
	return scanner.SeverityRank(sev) >= scanner.SeverityRank(scannerSeverityFromAPI(s.MinSeverity))
}

func buildDigestPayload(d Digest, f format) slackPayload {
	if f.Now.IsZero() {
		f.Now = time.Now()
	}
	count := func(imgs []DigestImage) int {
		n := 0
		for _, im := range imgs {
			n += len(im.Findings)
		}
		return n
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{
		{count(d.Overdue), "overdue"},
		{count(d.DueSoon), "due soon"},
		{count(d.LikelyNotAffected), "to review"},
		{count(d.Stale), "on stale images"},
	} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.what))
		}
	}
	title := ":calendar: Heimdall daily digest"
	text := title + ": " + strings.Join(parts, ", ")
	open := fmt.Sprintf("%d fixable, %d no fix yet", d.OpenFixable, d.OpenNoFix)
	if d.OpenLikelyNotAffected > 0 {
		open += fmt.Sprintf(", %d to review", d.OpenLikelyNotAffected)
	}
	head := fmt.Sprintf("*%s* · %s\nOpen on images in use: %s, across %d %s.",
		title, strings.Join(parts, ", "), open, d.Images, plural(d.Images, "image", "images"))
	blocks := []block{section(head)}

	window := "since the last digest"
	if d.Window > 0 {
		window = fmt.Sprintf("in the last %s", humanDuration(d.Window))
	}
	for _, sec := range []struct {
		title string
		imgs  []DigestImage
	}{
		{":rotating_light: *Overdue*: past the fix deadline", d.Overdue},
		{":hourglass_flowing_sand: *Due soon*", d.DueSoon},
		{"*New to review* " + window + ": the check says not affected. Confirm it or keep the finding open in Heimdall", d.LikelyNotAffected},
		{"*New on stale images* " + window + ": not in use, but still exposed if they run again", d.Stale},
	} {
		if len(sec.imgs) == 0 {
			continue
		}
		items := make([]batchItem, 0, len(sec.imgs))
		for _, im := range sec.imgs {
			items = append(items, batchItem{report: im.Report, findings: im.Findings, target: im.Target})
		}
		groups, _ := groupBatch(items, f)
		// Whole groups only, so a cut never lands inside a link.
		lines := []string{sec.title}
		size := len(sec.title)
		shown := 0
		for _, g := range groups {
			line := describeGroup(g, f) + "\n" + describeImages(g.images)
			if shown == maxDigestGroups || size+len(line)+2 > maxSectionText-200 {
				break
			}
			lines = append(lines, line)
			size += len(line) + 2
			shown++
		}
		if hidden := len(groups) - shown; hidden > 0 {
			lines = append(lines, fmt.Sprintf("_+%d more %s_", hidden, plural(hidden, "package", "packages")))
		}
		blocks = append(blocks, section(strings.Join(lines, "\n\n")))
	}
	if u := uiPageURL(f.UIBaseURL, "/vulnerabilities"); u != "" {
		links := link(u, "To fix in Heimdall")
		if len(d.LikelyNotAffected) > 0 || d.OpenLikelyNotAffected > 0 {
			links += " · " + link(uiPageURL(f.UIBaseURL, "/to-review"), "To review")
		}
		blocks = append(blocks, contextBlock(links))
	}
	return slackPayload{Channel: f.Channel, Username: f.Username, IconEmoji: f.IconEmoji, Text: text, Blocks: blocks}
}

func humanDuration(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		days := int(d / (24 * time.Hour))
		if days == 1 {
			return "day"
		}
		return fmt.Sprintf("%d days", days)
	}
	return d.String()
}
