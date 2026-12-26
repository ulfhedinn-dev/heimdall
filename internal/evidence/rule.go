// Package evidence decides whether scanner findings actually affect an image
// (false-positive elimination). A Rule names the configuration a CVE needs to
// be exploitable; the Engine looks for that configuration in the image's
// files and in the pods running it, and records a verdict with its evidence.
//
// A wrong "not affected" hides a real vulnerability, so verdicts are
// conservative: any reference to the vulnerable setting means Affected (not
// ruled out), and anything that could not be inspected means Unknown.
package evidence

import (
	"slices"
	"strings"
)

// Rule describes when a vulnerability can be ruled out.
type Rule struct {
	// ID identifies the rule in verdicts, flags and metrics.
	ID string
	// Version is bumped whenever the rule's logic changes, so cached image
	// results are recomputed.
	Version int
	// VulnIDs and Packages select the findings the rule covers. Packages are
	// matched against the scanner's package name.
	VulnIDs  []string
	Packages []string
	// Condition describes the vulnerable configuration, for evidence lines.
	Condition string
	// Patterns are matched case-insensitively. Any occurrence means the
	// vulnerable configuration cannot be ruled out.
	Patterns []string
	// UnknownPatterns mean configuration may be loaded from somewhere Heimdall
	// cannot inspect (e.g. a config server), which makes the verdict Unknown.
	UnknownPatterns []string
	// Words matches Patterns as whole, case-sensitive words (for command
	// names: "wget" but not "wgetch", "%wget" or "WGET"). UnknownPatterns
	// are not used with Words.
	Words bool
	// Ignore lists phrases that contain a pattern without being a use of it
	// (e.g. the mime.types path /etc/httpd/conf/mime.types). Words only.
	Ignore []string
	// ExcludeClasses are package path fragments (e.g. "org/postgresql/")
	// whose .class files are not searched: the vulnerable library's own code,
	// which necessarily mentions its own setting. Other files under these
	// paths are searched, since applications can ship resources there that
	// the library reads.
	ExcludeClasses []string
	// ExcludePaths are path fragments whose files are not searched at all,
	// e.g. the library's Maven metadata.
	ExcludePaths []string
	// ExcludeFiles are absolute paths of single files that are not searched,
	// matched exactly (e.g. /bin/busybox, not /opt/bin/busybox-wrapper.sh).
	ExcludeFiles []string
	// ExcludeDirs are absolute directory prefixes (ending in /) whose files
	// are not searched.
	ExcludeDirs []string
	// Justification is the OpenVEX justification for a NotAffected verdict.
	Justification string
	// NotCovered says what the search cannot see, shown with a NotAffected
	// verdict.
	NotCovered string
	// Source is the advisory the rule was written from.
	Source string
}

// matcher returns the matcher for the rule's patterns.
func (r *Rule) matcher() *matcher {
	if r.Words {
		return newWordMatcher(r.Patterns, r.Ignore)
	}
	return newMatcher(r.Patterns, r.UnknownPatterns)
}

// Covers reports whether the rule applies to a finding.
func (r *Rule) Covers(vulnID, pkg string) bool {
	return slices.Contains(r.VulnIDs, vulnID) && slices.Contains(r.Packages, pkg)
}

// excluded reports whether path falls under one of the rule's ExcludePaths.
func (r *Rule) excluded(path string) bool {
	if slices.Contains(r.ExcludeFiles, path) {
		return true
	}
	for _, d := range r.ExcludeDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	for _, p := range r.ExcludePaths {
		if strings.Contains(path, p) {
			return true
		}
	}
	if strings.HasSuffix(path, ".class") {
		for _, p := range r.ExcludeClasses {
			if strings.Contains(path, p) {
				return true
			}
		}
	}
	return false
}

// classify splits matcher results into rule hits and unknown hits.
func (r *Rule) classify(found []string, where string) (hits, unknown []Hit) {
	for _, f := range found {
		h := Hit{Pattern: f, Where: where}
		if containsFold(r.Patterns, f) {
			hits = append(hits, h)
		} else {
			unknown = append(unknown, h)
		}
	}
	return hits, unknown
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return strings.EqualFold(p, s) })
}

// PgJDBCSimpleQueryMode covers CVE-2026-134842: SQL injection in the
// PostgreSQL JDBC driver before 42.7.15. It is only exploitable with
// preferQueryMode=simple (not the default), standard_conforming_strings off
// and an attacker-controlled string parameter. The rule rules out the first
// condition: no reference to preferQueryMode anywhere in the application,
// its image or its pod configuration. The setting can be given as a JDBC URL
// parameter, a driver property, a DataSource setter (setPreferQueryMode),
// PGProperty.PREFER_QUERY_MODE or a relaxed-binding environment variable;
// all of these contain one of the patterns. The driver also reads
// org/postgresql/driverconfig.properties from the application's classpath,
// so only the driver's classes are excluded, not resources at that path.
var PgJDBCSimpleQueryMode = Rule{
	ID: "pgjdbc-CVE-2026-134842",
	// 2: the image config (entrypoint, cmd, env) and probe and lifecycle
	// commands are searched too.
	Version:   2,
	VulnIDs:   []string{"CVE-2026-134842"},
	Packages:  []string{"org.postgresql:postgresql"},
	Condition: "preferQueryMode=simple",
	Patterns:  []string{"preferquerymode", "prefer_query_mode"},
	// Config clients that load properties from a service at runtime: Spring
	// Cloud Config, Spring Cloud Kubernetes, Consul and Vault.
	UnknownPatterns: []string{
		"configserver:", "spring.cloud.config.uri", "spring_cloud_config_uri",
		"spring.cloud.kubernetes.config", "spring_cloud_kubernetes_config",
		"spring.cloud.consul.config", "spring_cloud_consul_config",
		"spring.cloud.vault", "spring_cloud_vault",
	},
	// The driver's classes (also when shaded into a fat jar or relocated
	// under another prefix, or as exploded classes) and its Maven metadata.
	ExcludeClasses: []string{"org/postgresql/"},
	ExcludePaths:   []string{"META-INF/maven/org.postgresql/"},
	Justification:  "vulnerable_code_cannot_be_controlled_by_adversary",
	NotCovered:     "values assembled at runtime (string building, reflection), config fetched from services other than those detected, server-side standard_conforming_strings",
	Source:         "https://brandefense.io/knowledge-hub/vulnerabilities/cve-2026-134842/",
}

// busyboxOwnFiles are files that name every applet because they implement
// them, not because anything runs them: the busybox binaries and the wget
// TLS helper. busyboxOwnDirs list applets or packages without running them:
// Alpine's applet path list, the package databases (whose install scripts
// only run at install time), package index caches and documentation.
var (
	busyboxOwnFiles = []string{
		"/bin/busybox", "/usr/bin/busybox", "/sbin/busybox", "/usr/sbin/busybox",
		"/bin/busybox.static", "/usr/bin/busybox.static",
		"/usr/bin/ssl_client",
	}
	busyboxOwnDirs = []string{
		"/etc/busybox-paths.d/",
		"/lib/apk/db/", "/var/lib/dpkg/", "/var/lib/rpm/", "/usr/lib/sysimage/rpm/",
		"/var/cache/apk/", "/var/lib/apt/lists/", "/var/cache/apt/",
		"/usr/share/doc/", "/usr/share/man/", "/usr/share/info/",
	}
)

// busyboxNotCovered is what an applet search cannot see.
const busyboxNotCovered = "commands typed into a shell in the container (kubectl exec, debug sessions), commands a program receives at runtime from users or jobs (CI runners, admin consoles) or builds from pieces, applets started through another name (a renamed copy or symlink of busybox)"

// BusyBoxWgetFTP covers CVE-2026-124747: a heap buffer overflow in busybox
// wget when it resumes an FTP download (-c) and the server reports a file
// smaller than the local part. It needs busybox wget to run against a
// malicious FTP server. The rule rules out the first step: nothing in the
// image or the pods' configuration runs wget at all. The word "wget" is
// searched everywhere (scripts, binaries, the image's entrypoint, cmd and
// env, pod commands, args, env, probes, lifecycle hooks and ConfigMaps); only
// busybox's own files, which list every applet, are excluded. As a whole,
// case-sensitive word: ncurses' wgetch and a Go format verb joined to the
// next string ("%wget records") are not uses. Any other mention, also of GNU
// wget or in a comment, means Affected.
var BusyBoxWgetFTP = Rule{
	ID:            "busybox-wget-CVE-2026-124747",
	Version:       1,
	VulnIDs:       []string{"CVE-2026-124747"},
	Packages:      []string{"busybox", "busybox-binsh", "busybox-static", "ssl_client"},
	Condition:     "busybox wget run",
	Patterns:      []string{"wget"},
	Words:         true,
	ExcludeFiles:  busyboxOwnFiles,
	ExcludeDirs:   busyboxOwnDirs,
	Justification: "vulnerable_code_not_in_execute_path",
	NotCovered:    busyboxNotCovered,
	Source:        "https://avd.aquasec.com/nvd/cve-2026-124747",
}

// BusyBoxHttpd covers CVE-2026-140044: busybox httpd started without a
// configured document root serves its working directory, which can disclose
// files. It needs busybox httpd to run. The rule rules that out: nothing in
// the image or the pods' configuration mentions the word httpd, other than
// in the mime.types paths that Go and Python read. Any other mention (also of
// another httpd or an httpd.conf) means Affected.
var BusyBoxHttpd = Rule{
	ID:        "busybox-httpd-CVE-2026-140044",
	Version:   1,
	VulnIDs:   []string{"CVE-2026-140044"},
	Packages:  []string{"busybox", "busybox-binsh", "busybox-static", "busybox-extras", "ssl_client"},
	Condition: "busybox httpd run",
	Patterns:  []string{"httpd"},
	Words:     true,
	// Go's mime package and Python's mimetypes read these mime.types files.
	Ignore:        []string{"/etc/httpd/conf/mime.types", "/etc/httpd/mime.types"},
	ExcludeFiles:  append(slices.Clone(busyboxOwnFiles), "/bin/busybox-extras", "/usr/bin/busybox-extras", "/usr/sbin/busybox-extras"),
	ExcludeDirs:   busyboxOwnDirs,
	Justification: "vulnerable_code_not_in_execute_path",
	NotCovered:    busyboxNotCovered,
	Source:        "https://avd.aquasec.com/nvd/cve-2026-140044",
}

// DefaultRules are the rules shipped with Heimdall.
func DefaultRules() []Rule {
	return []Rule{PgJDBCSimpleQueryMode, BusyBoxWgetFTP, BusyBoxHttpd}
}
