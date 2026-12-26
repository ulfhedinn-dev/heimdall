// Command linkagecheck runs Heimdall's ELF linkage rules (evidence.DefaultLinkageRules)
// on real images and prints, per image, what the image alone shows for each
// rule (pods are not inspected) and the numbers behind it: how many ELF files
// were read, how many could not be read and why, how many plugin-like files
// no executable reaches, and how many files were skipped as package metadata.
// It is how to measure the Unknown rate of the rules before trusting them.
//
//	go run ./hack/linkagecheck -platform linux/arm64 alpine:3.21 ghcr.io/fluxcd/helm-controller:v1.7.3
//	go run ./hack/linkagecheck -rule linkage-zlib-gzfile -v IMAGE...
//
// It is a validation tool for ULF-1203, not part of the operator. Images are
// pulled anonymously (or with the default keychain). It exits non-zero if an
// image could not be read.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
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
	only := flag.String("rule", "", "comma-separated rule IDs (default: all linkage rules)")
	tmp := flag.String("tmp", "", "temp dir for spooled files (default: OS temp)")
	timeout := flag.Duration("timeout", 20*time.Minute, "per image")
	verbose := flag.Bool("v", false, "print every line of evidence, not the first few")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: linkagecheck [-platform os/arch] [-rule id,...] [-v] IMAGE...")
		os.Exit(2)
	}
	plat, err := v1.ParsePlatform(*platform)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var rules []evidence.LinkageRule
	for _, r := range evidence.DefaultLinkageRules() {
		if *only == "" || contains(strings.Split(*only, ","), r.ID) {
			rules = append(rules, r)
		}
	}
	if len(rules) == 0 {
		fmt.Fprintln(os.Stderr, "no such rule")
		os.Exit(2)
	}
	ptrs := make([]*evidence.LinkageRule, len(rules))
	for i := range rules {
		ptrs[i] = &rules[i]
	}
	q := evidence.LinkageQueryFor(ptrs)
	src := &evidence.RegistryImageSource{Platform: *plat, TempDir: *tmp}
	failed := false
	for _, ref := range flag.Args() {
		digest, auth, err := resolve(ref, *plat)
		if err != nil {
			fmt.Printf("%s\tresolve: %v\n", ref, err)
			failed = true
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		start := time.Now()
		img, err := src.InspectLinkage(ctx, ref, digest, auth, *plat, q, evidence.LinkageLimits{MaxFileBytes: evidence.DefaultLinkageMaxFileBytes, MaxImageBytes: evidence.DefaultLinkageMaxImageBytes})
		cancel()
		if err != nil {
			fmt.Printf("%s\tERROR %v\n", ref, err)
			failed = true
			continue
		}
		fmt.Printf("%s\t%d ELF files, %d unreadable, %d gaps, %d metadata and %d stdlib files skipped, %d FFI files, %d interpreters %v, %s\n",
			ref, len(img.Files), len(img.Unreadable), len(img.Gaps), img.MetadataFiles, img.StdlibFiles, img.FFICount, len(img.Interpreters), img.Interpreters, time.Since(start).Round(time.Second))
		for reason, n := range unreadableReasons(img.Unreadable) {
			fmt.Printf("    unreadable x%d: %s\n", n, reason)
		}
		for i := range rules {
			status, lines := evidence.LinkageImageVerdict(&rules[i], img)
			fmt.Printf("%s\t%s\t%s\n", ref, rules[i].ID, status)
			max := 5
			if *verbose {
				max = len(lines)
			}
			for j, l := range lines {
				if j == max {
					fmt.Printf("    ... and %d more\n", len(lines)-max)
					break
				}
				fmt.Printf("    %s\n", l)
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}

// unreadableReasons groups "path: reason" lines by the reason.
func unreadableReasons(lines []string) map[string]int {
	out := map[string]int{}
	for _, l := range lines {
		if _, reason, ok := strings.Cut(l, ": "); ok {
			out[reason]++
		}
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.TrimSpace(x) == s {
			return true
		}
	}
	return false
}

// resolve returns the digest of ref and the credentials for its registry.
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
