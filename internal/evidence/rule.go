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
	// ExcludeClasses are package path fragments (e.g. "org/postgresql/")
	// whose .class files are not searched: the vulnerable library's own code,
	// which necessarily mentions its own setting. Other files under these
	// paths are searched, since applications can ship resources there that
	// the library reads.
	ExcludeClasses []string
	// ExcludePaths are path fragments whose files are not searched at all,
	// e.g. the library's Maven metadata.
	ExcludePaths []string
	// Justification is the OpenVEX justification for a NotAffected verdict.
	Justification string
}

// Covers reports whether the rule applies to a finding.
func (r *Rule) Covers(vulnID, pkg string) bool {
	return slices.Contains(r.VulnIDs, vulnID) && slices.Contains(r.Packages, pkg)
}

// excluded reports whether path falls under one of the rule's ExcludePaths.
func (r *Rule) excluded(path string) bool {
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
	ID:        "pgjdbc-CVE-2026-134842",
	Version:   1,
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
}

// DefaultRules are the rules shipped with Heimdall.
func DefaultRules() []Rule {
	return []Rule{PgJDBCSimpleQueryMode}
}
