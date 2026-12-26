package evidence

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
	"github.com/ulfhedinn-dev/heimdall/internal/scanner"
)

// SecureExecRule covers a CVE that can only be exploited through a program
// that gains privileges when it is executed: a setuid or setgid file, or a
// file with capabilities. Only then does the kernel set AT_SECURE, and the
// CVE is a bug in how the C library handles that case (for example an
// environment variable it should have ignored).
//
// The rule is NotAffected when no container running the image can gain
// privileges at exec. Either every container sets allowPrivilegeEscalation:
// false (no_new_privs, so setuid, setgid and file capabilities have no
// effect), or the image has no setuid, setgid or capability file and no
// container mounts a volume that could bring one in. Anything not inspected
// is Unknown.
type SecureExecRule struct {
	ID      string
	Version int
	// VulnIDs and Packages select the findings the rule covers.
	VulnIDs  []string
	Packages []string
	// Condition describes the vulnerable setup, for evidence lines.
	Condition string
	// NotCovered lists what the evidence cannot see, shown with a NotAffected
	// verdict.
	NotCovered []string
	// Source is the advisory the entry was taken from.
	Source string
	// Justification is the OpenVEX justification for a NotAffected verdict.
	Justification string
}

// Covers reports whether the rule applies to a finding.
func (r *SecureExecRule) Covers(vulnID, pkg string) bool {
	return slices.Contains(r.VulnIDs, vulnID) && slices.Contains(r.Packages, pkg)
}

// GlibcOutputCharset covers CVE-2026-136270: glibc honours OUTPUT_CHARSET in
// AT_SECURE programs, which lets a local user escalate privileges through a
// setuid or setgid program (or one with file capabilities).
var GlibcOutputCharset = SecureExecRule{
	ID:        "secureexec-CVE-2026-136270",
	Version:   1,
	VulnIDs:   []string{"CVE-2026-136270"},
	Packages:  []string{"glibc", "glibc-common", "glibc-minimal-langpack", "libc6", "libc-bin", "locales"},
	Condition: "a program that gains privileges at exec (setuid, setgid or file capabilities)",
	NotCovered: []string{
		"privileges gained at exec through a security module (an SELinux domain transition, an AppArmor profile change)",
		"executables a container reads from somewhere other than the image and the volumes listed (for example downloaded and run by the application)",
	},
	Source:        "https://avd.aquasec.com/nvd/cve-2026-136270",
	Justification: "vulnerable_code_not_in_execute_path",
}

// DefaultSecureExecRules are the secure-exec rules shipped with Heimdall.
func DefaultSecureExecRules() []SecureExecRule {
	return []SecureExecRule{GlibcOutputCharset}
}

// SecureExecImage lists the files of an image that gain privileges at exec.
type SecureExecImage struct {
	// Files are the setuid, setgid and file-capability regular files, each
	// as "path (setuid)" etc., sorted. At most maxSecureExecFiles are kept;
	// Count is the total.
	Files []string
	Count int
	// Searched is the number of regular files whose headers were read.
	Searched int
}

const maxSecureExecFiles = 10

// SecureExecSource lists an image's privilege-gaining files.
type SecureExecSource interface {
	InspectSecureExec(ctx context.Context, imageRef, digest string, auth authn.Authenticator) (SecureExecImage, error)
}

// capabilityXattr is the PAX record holding a file's capabilities.
const capabilityXattr = "SCHILY.xattr.security.capability"

// InspectSecureExec implements SecureExecSource. Only tar headers are read:
// the mode bits and the security.capability extended attribute of every
// regular file in the flattened filesystem (whiteouts applied).
func (s *RegistryImageSource) InspectSecureExec(ctx context.Context, imageRef, digest string, auth authn.Authenticator) (SecureExecImage, error) {
	ref, err := name.ParseReference(imageRef, name.WeakValidation)
	if err != nil {
		return SecureExecImage{}, fmt.Errorf("parse image ref %q: %w", imageRef, err)
	}
	pinned, err := name.NewDigest(ref.Context().Name()+"@"+digest, name.WeakValidation)
	if err != nil {
		return SecureExecImage{}, fmt.Errorf("pin %q to %q: %w", imageRef, digest, err)
	}
	if auth == nil {
		auth = authn.Anonymous
	}
	img, err := remote.Image(pinned, remote.WithContext(ctx), remote.WithAuth(auth), remote.WithPlatform(s.Platform))
	if err != nil {
		return SecureExecImage{}, fmt.Errorf("fetch image: %w", err)
	}
	fs := mutate.Extract(img)
	defer func() { _ = fs.Close() }()
	return secureExecFiles(ctx, tar.NewReader(fs))
}

func secureExecFiles(ctx context.Context, tr *tar.Reader) (SecureExecImage, error) {
	var res SecureExecImage
	for {
		if err := ctx.Err(); err != nil {
			return SecureExecImage{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return SecureExecImage{}, fmt.Errorf("read image filesystem: %w", err)
		}
		// Hard links carry their own mode bits and may be the only entry for
		// a setuid file (the target is listed elsewhere without them).
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeLink {
			continue
		}
		res.Searched++
		var what []string
		if hdr.Mode&0o4000 != 0 {
			what = append(what, "setuid")
		}
		if hdr.Mode&0o2000 != 0 {
			what = append(what, "setgid")
		}
		if _, ok := hdr.PAXRecords[capabilityXattr]; ok {
			what = append(what, "file capabilities")
		}
		if len(what) == 0 {
			continue
		}
		res.Count++
		p := "/" + strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		res.Files = append(res.Files, fmt.Sprintf("%s (%s)", p, strings.Join(what, ", ")))
	}
	sort.Strings(res.Files)
	if len(res.Files) > maxSecureExecFiles {
		res.Files = res.Files[:maxSecureExecFiles]
	}
	return res, nil
}

// PrivilegeResult is what the pods running an image allow at exec.
type PrivilegeResult struct {
	Pods       []string // namespace/name/container inspected
	Namespaces []string // sorted
	// Escalating are the containers that may gain privileges at exec:
	// "namespace/name/container: why".
	Escalating []string
	// Volumes are mounts that may bring in files the image search does not
	// see: "namespace/name/container: type volume name".
	Volumes []string
	Gaps    []string
}

// Privileges reads, for every container running the image, whether it may
// gain privileges at exec and which volumes it mounts.
func (p *PodInspector) Privileges(ctx context.Context, refs []heimdallv1alpha1.PodRef) PrivilegeResult {
	var res PrivilegeResult
	namespaces := map[string]bool{}
	done := map[string]bool{}
	for _, ref := range refs {
		if ref.ContainerKind == "ephemeralContainer" {
			continue // debug containers don't serve the application
		}
		id := ref.Namespace + "/" + ref.Name + "/" + ref.ContainerName
		if done[id] {
			continue
		}
		done[id] = true
		var pod corev1.Pod
		if err := p.Pods.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &pod); err != nil {
			if !apierrors.IsNotFound(err) {
				res.Gaps = append(res.Gaps, fmt.Sprintf("pod %s/%s: %v", ref.Namespace, ref.Name, err))
			}
			continue
		}
		c := findContainer(&pod, ref.ContainerName)
		if c == nil {
			continue
		}
		res.Pods = append(res.Pods, id)
		namespaces[ref.Namespace] = true
		if why := escalation(c); why != "" {
			res.Escalating = append(res.Escalating, id+": "+why)
		}
		volumes := map[string]*corev1.Volume{}
		for i := range pod.Spec.Volumes {
			volumes[pod.Spec.Volumes[i].Name] = &pod.Spec.Volumes[i]
		}
		for _, m := range c.VolumeMounts {
			if v := volumes[m.Name]; v != nil && bringsFiles(v) {
				res.Volumes = append(res.Volumes, fmt.Sprintf("%s: %s volume %s", id, volumeType(v), v.Name))
			}
		}
	}
	for ns := range namespaces {
		res.Namespaces = append(res.Namespaces, ns)
	}
	sort.Strings(res.Namespaces)
	return res
}

// escalation says why a container may gain privileges at exec, or "" when
// it sets allowPrivilegeEscalation: false. The API refuses that setting
// together with privileged or CAP_SYS_ADMIN, so false is reliable.
func escalation(c *corev1.Container) string {
	sc := c.SecurityContext
	switch {
	case sc == nil || sc.AllowPrivilegeEscalation == nil:
		return "allowPrivilegeEscalation not set (defaults to true)"
	case *sc.AllowPrivilegeEscalation:
		return "allowPrivilegeEscalation: true"
	}
	return ""
}

// bringsFiles reports whether a volume can hold executables that are not in
// the image, owned by another user, with setuid, setgid or capabilities.
// ConfigMap, Secret, Downward API and projected files have no such bits (the
// API limits their modes to 0777); an emptyDir only holds what the pod
// wrote, and a container can't give another owner's privileges to its files.
func bringsFiles(v *corev1.Volume) bool {
	switch {
	case v.ConfigMap != nil, v.Secret != nil, v.DownwardAPI != nil, v.Projected != nil, v.EmptyDir != nil:
		return false
	}
	return true
}

func (e *Engine) assessSecureExec(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator, rule *SecureExecRule) scanner.Assessment {
	a := scanner.Assessment{Rule: rule.ID, RuleVersion: rule.Version, AssessedAt: e.now()}
	notAffected := func(lines ...string) scanner.Assessment {
		a.Status = scanner.AssessmentNotAffected
		a.Justification = rule.Justification
		a.Evidence = append([]string{fmt.Sprintf("no running container can start %s (source %s):", rule.Condition, rule.Source)}, lines...)
		for _, nc := range rule.NotCovered {
			a.Evidence = append(a.Evidence, "not covered: "+nc)
		}
		return a
	}
	unknown := func(lines ...string) scanner.Assessment {
		a.Status = scanner.AssessmentUnknown
		a.Evidence = append([]string{fmt.Sprintf("could not rule out %s (source %s):", rule.Condition, rule.Source)}, lines...)
		return a
	}

	if e.Pods == nil {
		return unknown("no pod inspector configured")
	}
	pods := e.Pods.Privileges(ctx, inv.Spec.Pods)
	if len(pods.Gaps) > 0 {
		return unknown(pods.Gaps...)
	}
	if len(pods.Pods) == 0 {
		return unknown("no running pod to inspect")
	}
	if len(pods.Escalating) == 0 {
		out := notAffected(fmt.Sprintf("every container sets allowPrivilegeEscalation: false, so setuid, setgid and file capabilities give no privileges (%s)", strings.Join(pods.Pods, ", ")))
		out.Applied = e.applies(rule.ID, pods.Namespaces)
		return out
	}

	// Some container may gain privileges: rule it out by what it can execute.
	fix := "setting allowPrivilegeEscalation: false on " + strings.Join(trimWhy(pods.Escalating), ", ") + " would rule it out"
	img, err := e.secureExecImage(ctx, inv, auth)
	if err != nil {
		return unknown("image not searched: "+err.Error(), fix)
	}
	if img.Count > 0 {
		a.Status = scanner.AssessmentAffected
		a.Evidence = []string{fmt.Sprintf("%s not ruled out (source %s): the image has %d such file(s) and %s", rule.Condition, rule.Source, img.Count, strings.Join(pods.Escalating, "; "))}
		a.Evidence = append(a.Evidence, img.Files...)
		a.Evidence = append(a.Evidence, fix)
		return a
	}
	if len(pods.Volumes) > 0 {
		return unknown(append(append([]string{"volumes not searched for setuid, setgid or capability files:"}, pods.Volumes...), fix)...)
	}
	// The image was searched for the scanner's platform; pods on another
	// platform run another image.
	if gap := e.platformGap(ctx, inv); gap != "" {
		return unknown(gap, fix)
	}
	out := notAffected(
		fmt.Sprintf("image: no setuid, setgid or file-capability file among %d regular files (platform %s/%s)", img.Searched, e.ScanPlatform.OS, e.ScanPlatform.Architecture),
		"pods mount no volume that could bring one in: "+strings.Join(pods.Pods, ", "),
	)
	out.Applied = e.applies(rule.ID, pods.Namespaces)
	return out
}

// trimWhy drops the reason from "id: why" entries.
func trimWhy(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, s := range entries {
		id, _, _ := strings.Cut(s, ": ")
		out = append(out, id)
	}
	return out
}

// platformGap returns why the scanned platform's image may not be what the
// pods run, or "".
func (e *Engine) platformGap(ctx context.Context, inv *heimdallv1alpha1.ImageInventory) string {
	nodes := e.Pods.Nodes(ctx, inv.Spec.Pods)
	if len(nodes.Gaps) > 0 {
		return "nodes not read: " + strings.Join(nodes.Gaps, "; ")
	}
	for _, n := range nodes.Nodes {
		if n.OS != e.ScanPlatform.OS || n.Arch != e.ScanPlatform.Architecture {
			return fmt.Sprintf("node %s runs %s/%s but the image was searched for %s/%s", n.Name, n.OS, n.Arch, e.ScanPlatform.OS, e.ScanPlatform.Architecture)
		}
	}
	return ""
}

// secureExecImage reads the image's privilege-gaining files, with the same
// caching, failure backoff and one-at-a-time limit as image searches.
func (e *Engine) secureExecImage(ctx context.Context, inv *heimdallv1alpha1.ImageInventory, auth authn.Authenticator) (SecureExecImage, error) {
	if e.SecureExecImages == nil {
		return SecureExecImage{}, fmt.Errorf("no image source configured")
	}
	key := fmt.Sprintf("secureexec|%s|%s/%s", inv.Spec.ImageDigest, e.ScanPlatform.OS, e.ScanPlatform.Architecture)
	if res, err, ok := e.scached(key); ok {
		return res, err
	}
	timeout := e.ImageTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ictx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	e.slotOnce.Do(func() { e.slot = make(chan struct{}, 1) })
	select {
	case e.slot <- struct{}{}:
		defer func() { <-e.slot }()
	case <-ictx.Done():
		return SecureExecImage{}, fmt.Errorf("another image search is still running")
	}
	if res, err, ok := e.scached(key); ok {
		return res, err
	}
	res, err := e.SecureExecImages.InspectSecureExec(ictx, inv.Spec.ImageRef, inv.Spec.ImageDigest, auth)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.scache == nil || len(e.scache) >= maxCachedImages {
		e.scache = map[string]SecureExecImage{}
	}
	if e.failures == nil || len(e.failures) >= maxCachedImages {
		e.failures = map[string]time.Time{}
	}
	if err != nil {
		inspectionsTotal.WithLabelValues("error").Inc()
		e.failures[key] = e.now()
		return SecureExecImage{}, err
	}
	inspectionsTotal.WithLabelValues("success").Inc()
	delete(e.failures, key)
	e.scache[key] = res
	return res, nil
}

func (e *Engine) scached(key string) (SecureExecImage, error, bool) { //nolint:revive // the bool reports a cache hit
	e.mu.Lock()
	defer e.mu.Unlock()
	if res, ok := e.scache[key]; ok {
		return res, nil, true
	}
	if at, ok := e.failures[key]; ok && e.now().Sub(at) < failureBackoff {
		return SecureExecImage{}, fmt.Errorf("search failed at %s; retried after %s", at.UTC().Format(time.RFC3339), failureBackoff), true
	}
	return SecureExecImage{}, nil, false
}
