package evidence

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// PlatformRule covers a CVE that only affects some platforms: an operating
// system (e.g. a Go net bug on Windows) and/or a word size (e.g. an OpenSSL
// overflow on 32-bit systems). The entries are a small reviewed table; each
// must link the advisory it was taken from.
//
// The rule is NotAffected only when every running instance is positively on
// an unaffected platform. A 32-bit userland on a 64-bit kernel (an armhf
// image on an arm64 node) is on an affected platform, so word size is judged
// from the node, the image config and the ELF class of the affected library,
// and any 32-bit signal is Affected.
type PlatformRule struct {
	ID      string
	Version int
	// VulnIDs and Packages select the findings the rule covers.
	VulnIDs  []string
	Packages []string
	// Condition describes the affected platform, for evidence lines.
	Condition string
	// AffectedOS lists the operating systems (GOOS names) the CVE affects.
	// Empty means the CVE does not depend on the OS.
	AffectedOS []string
	// AffectedWordBits is the word size (32) the CVE affects. Zero means the
	// CVE does not depend on word size.
	AffectedWordBits int
	// Libraries are file name prefixes (e.g. "libcrypto.so") of the affected
	// code, whose ELF class is checked when AffectedWordBits is set.
	Libraries []string
	// NotCovered lists what the evidence cannot see, shown with a NotAffected
	// verdict.
	NotCovered []string
	// Source is the advisory the entry was taken from.
	Source string
	// Justification is the OpenVEX justification for a NotAffected verdict.
	Justification string
}

// Covers reports whether the rule applies to a finding.
func (r *PlatformRule) Covers(vulnID, pkg string) bool {
	return slices.Contains(r.VulnIDs, vulnID) && slices.Contains(r.Packages, pkg)
}

// OpenSSL32Bit covers CVE-2026-31789: a heap buffer overflow converting an
// oversized OCTET STRING to hex, which only happens on 32-bit platforms.
var OpenSSL32Bit = PlatformRule{
	ID:               "platform-CVE-2026-31789",
	Version:          1,
	VulnIDs:          []string{"CVE-2026-31789"},
	Packages:         []string{"libcrypto3", "libssl3", "libssl3t64", "openssl"},
	Condition:        "32-bit platform",
	AffectedWordBits: 32,
	Libraries:        []string{"libcrypto.so", "libssl.so"},
	NotCovered:       []string{"the library's code linked statically into other binaries", "OpenSSL bundled under another file name (vendored or mangled copies)"},
	Source:           "https://www.cve.org/CVERecord?id=CVE-2026-31789",
	Justification:    "vulnerable_code_not_present",
}

// GoNetWindows covers CVE-2026-39836: Dial and LookupPort in Go's net panic on
// a NUL byte, on Windows only.
var GoNetWindows = PlatformRule{
	ID:            "platform-CVE-2026-39836",
	Version:       1,
	VulnIDs:       []string{"CVE-2026-39836"},
	Packages:      []string{"stdlib"},
	Condition:     "Windows",
	AffectedOS:    []string{"windows"},
	NotCovered:    []string{"Go binaries built for Windows and shipped as files inside a non-Windows image (the finding does not say which binary it is for)"},
	Source:        "https://www.cve.org/CVERecord?id=CVE-2026-39836",
	Justification: "vulnerable_code_not_present",
}

// DefaultPlatformRules are the platform rules shipped with Heimdall.
func DefaultPlatformRules() []PlatformRule {
	return []PlatformRule{OpenSSL32Bit, GoNetWindows}
}

// LibClass is the ELF class of one library file in an image.
type LibClass struct {
	Path string
	Bits int // 32 or 64
}

// PlatformImage is what the image resolved for one platform shows.
type PlatformImage struct {
	OS, Arch, Variant string // from the image config
	Libs              []LibClass
	Gaps              []string
}

// PlatformSource inspects the image that runs on a platform: for a
// multi-arch index, the platform's own manifest and config, not the index.
// When libs are given, the ELF class of every matching file is recorded.
type PlatformSource interface {
	InspectPlatform(ctx context.Context, imageRef, digest string, auth authn.Authenticator, plat v1.Platform, libs []string) (PlatformImage, error)
}

// wordBits returns the word size of a GOARCH architecture, or 0 if unknown.
func wordBits(arch string) int {
	switch arch {
	case "amd64", "arm64", "ppc64", "ppc64le", "s390x", "riscv64", "loong64", "mips64", "mips64le":
		return 64
	case "386", "arm", "mips", "mipsle":
		return 32
	}
	return 0
}

type verdict int

const (
	vNotAffected verdict = iota
	vUnknown
	vAffected
)

// combine merges the platform constraints of one instance: it is affected
// only if every constraint says so, and unaffected if any constraint rules it
// out.
func combine(cs ...verdict) verdict {
	out := vAffected
	for _, c := range cs {
		switch c {
		case vNotAffected:
			return vNotAffected
		case vUnknown:
			out = vUnknown
		}
	}
	return out
}

// instance is a node and the image resolved for its platform.
type instance struct {
	node NodeInfo
	img  PlatformImage
}

// judgeOS reports whether the instance runs on an affected OS.
func (r *PlatformRule) judgeOS(in instance) (verdict, string) {
	if slices.Contains(r.AffectedOS, in.node.OS) || slices.Contains(r.AffectedOS, in.img.OS) {
		return vAffected, fmt.Sprintf("node %s runs %s and the image is for %s: %s is affected", in.node.Name, in.node.OS, in.img.OS, r.Condition)
	}
	if in.node.OS == "" || in.img.OS == "" || in.node.OS != in.img.OS {
		return vUnknown, fmt.Sprintf("node %s OS %q does not match image OS %q", in.node.Name, in.node.OS, in.img.OS)
	}
	return vNotAffected, fmt.Sprintf("node %s and its image are %s", in.node.Name, in.node.OS)
}

// judgeBits reports whether the instance is 32-bit, from the node, the image
// config and the library files. Any 32-bit signal wins.
func (r *PlatformRule) judgeBits(in instance) (verdict, string) {
	signals := []struct {
		what string
		bits int
	}{
		{"node " + in.node.Name + " architecture " + in.node.Arch, wordBits(in.node.Arch)},
		{"image architecture " + in.img.Arch + in.img.Variant, wordBits(in.img.Arch)},
	}
	for _, l := range in.img.Libs {
		signals = append(signals, struct {
			what string
			bits int
		}{"ELF class of " + l.Path, l.Bits})
	}
	var unknown []string
	for _, s := range signals {
		switch s.bits {
		case r.AffectedWordBits:
			return vAffected, fmt.Sprintf("%s is %d-bit: %s is affected", s.what, s.bits, r.Condition)
		case 0:
			unknown = append(unknown, s.what+" is unknown")
		}
	}
	if len(in.img.Libs) == 0 {
		unknown = append(unknown, "no "+strings.Join(r.Libraries, "/")+" ELF file found in the image")
	}
	if len(unknown) > 0 {
		return vUnknown, fmt.Sprintf("node %s: %s", in.node.Name, strings.Join(unknown, "; "))
	}
	return vNotAffected, fmt.Sprintf("node %s (%s), image %s%s and %d library file(s) are all 64-bit", in.node.Name, in.node.Arch, in.img.Arch, in.img.Variant, len(in.img.Libs))
}

// judge returns the verdict for one instance with its evidence line.
func (r *PlatformRule) judge(in instance, scanned v1.Platform) (verdict, string) {
	var cs []verdict
	var lines []string
	if len(r.AffectedOS) > 0 {
		v, l := r.judgeOS(in)
		cs, lines = append(cs, v), append(lines, l)
	}
	if r.AffectedWordBits != 0 {
		v, l := r.judgeBits(in)
		cs, lines = append(cs, v), append(lines, l)
	}
	v := combine(cs...)
	// The finding comes from the scanner's platform; if the pods run another
	// (or the scanner's platform is not known), it may not describe what ran.
	// Affected still stands.
	if v == vNotAffected && (in.img.Arch != scanned.Architecture || in.img.OS != scanned.OS) {
		return vUnknown, fmt.Sprintf("node %s runs %s/%s but the finding was scanned on %s/%s", in.node.Name, in.img.OS, in.img.Arch, scanned.OS, scanned.Architecture)
	}
	return v, strings.Join(lines, "; ")
}

func (e *Engine) assessPlatformRule(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, rule *PlatformRule) scanner.Assessment {
	a := scanner.Assessment{Rule: rule.ID, RuleVersion: rule.Version, AssessedAt: e.now()}
	var nodes NodeResult
	if e.Pods != nil {
		nodes = e.Pods.Nodes(ctx, inv.Spec.Pods)
	}
	gaps := slices.Clone(nodes.Gaps)
	if len(nodes.Nodes) == 0 {
		gaps = append(gaps, "no running pod to inspect")
	}
	if e.Platforms == nil {
		gaps = append(gaps, "no image source configured")
	}

	var affected, unknown, ok []string
	if e.Platforms != nil {
		for _, n := range nodes.Nodes {
			if n.OS == "" || n.Arch == "" {
				gaps = append(gaps, fmt.Sprintf("node %s reports no OS or architecture", n.Name))
				continue
			}
			var libs []string
			if rule.AffectedWordBits != 0 {
				libs = rule.Libraries
			}
			img, err := e.platformImage(ctx, inv, auth, rule, v1.Platform{OS: n.OS, Architecture: n.Arch}, libs)
			if err != nil {
				gaps = append(gaps, fmt.Sprintf("image for %s/%s (node %s) not inspected: %v", n.OS, n.Arch, n.Name, err))
				continue
			}
			for _, g := range img.Gaps {
				if !slices.Contains(gaps, g) {
					gaps = append(gaps, g)
				}
			}
			v, line := rule.judge(instance{node: n, img: img}, e.ScanPlatform)
			line += fmt.Sprintf(" (pods %s)", strings.Join(n.Pods, ", "))
			switch v {
			case vAffected:
				affected = append(affected, line)
			case vUnknown:
				unknown = append(unknown, line)
			default:
				ok = append(ok, line)
			}
		}
	}

	switch {
	case len(affected) > 0:
		a.Status = scanner.AssessmentAffected
		a.Evidence = append([]string{fmt.Sprintf("%s not ruled out (source %s):", rule.Condition, rule.Source)}, affected...)
	case len(unknown) > 0 || len(gaps) > 0:
		a.Status = scanner.AssessmentUnknown
		a.Evidence = append([]string{fmt.Sprintf("could not rule out %s (source %s):", rule.Condition, rule.Source)}, append(unknown, gaps...)...)
	default:
		a.Status = scanner.AssessmentNotAffected
		a.Justification = rule.Justification
		a.Evidence = append([]string{fmt.Sprintf("every running instance is outside the affected platform (%s; source %s)", rule.Condition, rule.Source)}, ok...)
		for _, nc := range rule.NotCovered {
			a.Evidence = append(a.Evidence, "not covered: "+nc)
		}
		a.Evidence = append(a.Evidence, "snapshot: reflects the nodes the pods are on now; a pod rescheduled onto another platform is only re-assessed at the next scan")
		a.Applied = e.applies(rule.ID, nodes.Namespaces)
	}
	sort.Strings(a.Evidence[1:])
	return a
}
