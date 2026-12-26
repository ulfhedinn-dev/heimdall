// Command rulecheck runs the image half of Heimdall's configuration checks
// (evidence.DefaultRules) and secure-exec checks (DefaultSecureExecRules) on
// real images. For configuration checks it prints what the image search
// found: hits, runtime-config hints and gaps. For secure-exec checks it lists
// the setuid, setgid and file-capability files. Pods are not inspected, so
// "clean" means only that the image itself does not rule the check out; the
// operator also looks at the pods running it.
//
//	go run ./hack/rulecheck -platform linux/arm64 ghcr.io/fluxcd/helm-controller:v1.7.3 ...
//	go run ./hack/rulecheck -rule busybox-wget-CVE-2026-124747 IMAGE...
//
// It is a validation tool for ULF-1322, not part of the operator. Images are
// pulled anonymously (or with the default keychain). It exits non-zero if an
// image could not be searched.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/ulfhedinn-dev/heimdall/internal/evidence"
)

func main() {
	platform := flag.String("platform", "linux/arm64", "image platform os/arch[/variant]")
	only := flag.String("rule", "", "comma-separated rule IDs (default: all configuration checks)")
	tmp := flag.String("tmp", "", "temp dir for spooled archives (default: OS temp)")
	timeout := flag.Duration("timeout", 10*time.Minute, "per image and check")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: rulecheck [-platform os/arch] [-rule id,...] IMAGE...")
		os.Exit(2)
	}
	plat, err := v1.ParsePlatform(*platform)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var rules []evidence.Rule
	for _, r := range evidence.DefaultRules() {
		if *only == "" || contains(strings.Split(*only, ","), r.ID) {
			rules = append(rules, r)
		}
	}
	var secure []evidence.SecureExecRule
	for _, r := range evidence.DefaultSecureExecRules() {
		if *only == "" || contains(strings.Split(*only, ","), r.ID) {
			secure = append(secure, r)
		}
	}
	src := &evidence.RegistryImageSource{Platform: *plat, TempDir: *tmp}
	failed := false
	for _, ref := range flag.Args() {
		digest, auth, err := resolve(ref, *plat)
		if err != nil {
			fmt.Printf("%s: resolve: %v\n", ref, err)
			failed = true
			continue
		}
		for i := range rules {
			r := &rules[i]
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			res, err := src.Inspect(ctx, ref, digest, auth, r)
			cancel()
			if err != nil {
				fmt.Printf("%s\t%s\tERROR %v\n", ref, r.ID, err)
				failed = true
				continue
			}
			verdict := "clean"
			switch {
			case len(res.Hits) > 0:
				verdict = "HIT"
			case len(res.Gaps) > 0 || len(res.UnknownHits) > 0:
				verdict = "GAP"
			}
			fmt.Printf("%s\t%s\t%s\tfiles=%d entries=%d\n", ref, r.ID, verdict, res.Files, res.Entries)
			for _, h := range res.Hits {
				fmt.Printf("    hit %q in %s\n", h.Pattern, h.Where)
			}
			for _, h := range res.UnknownHits {
				fmt.Printf("    runtime config %q in %s\n", h.Pattern, h.Where)
			}
			for _, g := range res.Gaps {
				fmt.Printf("    gap %s\n", g)
			}
		}
		for _, r := range secure {
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			res, err := src.InspectSecureExec(ctx, ref, digest, auth)
			cancel()
			if err != nil {
				fmt.Printf("%s\t%s\tERROR %v\n", ref, r.ID, err)
				failed = true
				continue
			}
			verdict := "clean"
			if res.Count > 0 {
				verdict = fmt.Sprintf("%d privilege-gaining file(s)", res.Count)
			}
			fmt.Printf("%s\t%s\t%s\tfiles=%d\n", ref, r.ID, verdict, res.Searched)
			for _, f := range res.Files {
				fmt.Printf("    %s\n", f)
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.TrimSpace(x) == s {
			return true
		}
	}
	return false
}

// resolve returns the digest of ref (of the index, as the scanner records)
// and the credentials for its registry.
func resolve(ref string, plat v1.Platform) (string, authn.Authenticator, error) {
	r, err := name.ParseReference(ref, name.WeakValidation)
	if err != nil {
		return "", nil, err
	}
	auth, err := authn.DefaultKeychain.Resolve(r.Context())
	if err != nil {
		return "", nil, err
	}
	desc, err := remote.Head(r, remote.WithAuth(auth), remote.WithPlatform(plat))
	if err != nil {
		return "", nil, err
	}
	return desc.Digest.String(), auth, nil
}
