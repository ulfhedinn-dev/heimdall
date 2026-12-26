# Go symbol rule: validation on real images (ULF-1202)

Validation of the `go-symbols` false-positive rule on the images from the ULF-1202 task, on 2026-12-26 with the embedded snapshot of the Go vulnerability database dated 2026-12-16. Reproduce with `go run ./hack/govalidate -platform linux/arm64 IMAGE...` and `go run ./hack/gosymcheck BINARY...` (`-extract DIR` on govalidate writes the Go executables out). Images were pulled by tag, which moves: pin `IMAGE@sha256:…` with the digests below to get the same numbers. Both tools exit non-zero on a failed pull, an unreadable binary or a mismatch; govalidate also warns when advisory ranges could not be fetched (it then counts those advisories as applying, which can only inflate the totals). To run the govulncheck comparison: `go install golang.org/x/vuln/cmd/govulncheck@latest`, then `govulncheck -mode=binary -format json BINARY`.

## Method

For each image (linux/arm64, pulled by tag, digests below) `govalidate` reads every executable ELF file with the same code the operator uses (`gobin.Read`, `EvalBinary`). For every module a binary was built with, and for the standard library, it asks every snapshot advisory that applies to the binary's own version (version ranges are fetched live from vuln.go.dev, because the snapshot deliberately drops them), as if Trivy had reported it. This is an upper bound on Trivy's findings (Trivy decides applicability itself), but it uses the same advisories and the same versions.

| Image | Digest | Go executables read |
|---|---|---|
| grafana/loki:3.6.11 | sha256:267f1a2e… | 1 |
| grafana/promtail:3.5.1 | sha256:a17636c2… | 1 |
| quay.io/thanos/thanos:v0.42.5 | sha256:437d3deb… | 1 |
| alpine/k8s:1.34.1 | sha256:37d43c23… | 14 |
| cloudflare/cloudflared:latest | sha256:e159df71… | 1 |
| postgres:18-alpine (gosu) | sha256:b9b4c430… | 1 |

## Results: (CVE, module) pairs asked (an upper bound on findings)

A pair is settled across binaries: Affected if any binary links a listed symbol, else Unknown if any binary can't be judged, else NotAffected.

| Image (pairs asked) | NotAffected | Affected | Unknown |
|---|---|---|---|
| loki 3.6.11 | 34 | 56 | 10 |
| promtail 3.5.1 | 51 | 76 | 4 |
| thanos v0.42.5 | 9 | 21 | 10 |
| alpine/k8s 1.34.1 | 71 | 119 | 20 |
| cloudflared (latest) | 0 | 0 | 0 (nothing in range) |
| postgres:18-alpine (gosu) | 66 | 0 | 0 |
| **Total** | **231 (42%)** | **272 (50%)** | **44 (8%)** |

Unknown is almost entirely advisories with no symbol list (the database has none for unreviewed advisories, e.g. most prometheus/otel/grpc entries on thanos). They stay as the scanner reported them.

CVEs named in the task:

- CVE-2026-78661 (x/net/html): NotAffected in loki, promtail, thanos and alpine/k8s. The binaries link the tokenizer but not `Parse`/`ParseFragment` or the parser.
- gosu in postgres:18-alpine: NotAffected for CVE-2025-68121 (crypto/tls), -97044, -97048, -97049 and -97053; gosu links none of the listed symbols.
- CVE-2026-97044, -97048, -97049, -97053 (stdlib net/http, mime/multipart) and CVE-2026-116591 (klauspost/compress): Affected in loki, promtail and thanos, which serve HTTP and use zstd. In alpine/k8s the verdict differs per binary (a mix of NotAffected and Affected binaries), so those stay Affected for the image.
- CVE-2025-68121 and CVE-2026-33186 (grpc authz): Affected in promtail. In alpine/k8s Affected in at least one binary.
- CVE-2026-37236 and CVE-2026-97050 are not in the snapshot (2026-12-16), so this rule gives them no verdict.

These are advisory x module pairs asked of the binaries, not Trivy findings, so read them as an upper bound on what the rule can settle. It helps most for library CVEs in a package a binary only partly links (x/net/html), for small tools without TLS or HTTP (gosu, the CLI tools in alpine/k8s), and not for stdlib net/http CVEs in HTTP servers, which stay Affected, as they should.

## Cross-check against govulncheck

`govulncheck v1.11.0 -mode=binary` was run on 18 of the extracted binaries (one duplicate skipped) with the same database. Ten of them are stripped (no `.symtab`: loki, promtail, helm, kubectl, kustomize, eksctl, vals, yq, aws-iam-authenticator, helm-cm-push).

- **Stripped binaries** (built with `-s -w`, no `.symtab`): govulncheck cannot find the Go version symbol, so it falls back to "all listed symbols are present" and reports function-level findings for functions that Heimdall does not find in the binary (e.g. `html.Parse` in loki, whose function table has no `html.Parse`, which `debug/gosym` confirms). Heimdall reads the function table directly and does not need the symbol table. The comparison with govulncheck was run once on this host; the reviewer could not reproduce it because govulncheck was not installed there, so treat the govulncheck counts as not independently reproduced. The function-table result itself is covered by the gosym check below.
- **Unstripped binaries** (govulncheck has real symbol data; 8 of the 18 binaries keep `.symtab`; 5 of them have advisories in range): across them govulncheck reports 167 advisories at function level and Heimdall says Affected for 161. They agree on 155. **Heimdall said NotAffected for 0 advisories where govulncheck reports a function.** The differences: 7 where Heimdall says Unknown (the advisory has no symbol list); 5 that Heimdall's range check in this tool treats as out of range (a difference in the tool's version-range parsing, not in the rule, which takes the version from the scanner); and 6 where Heimdall says Affected because an advisory names a whole package and govulncheck reports no function.
- Advisories with no symbol list: Heimdall says Unknown; govulncheck assumes everything is present.

## Independent check of the symbol reader

`gosymcheck` compares `gobin.Has` with `debug/gosym` (the standard library's function table reader) for every one of the 10094 distinct symbols the snapshot names, on all 19 binaries: **0 mismatches** (a function gosym finds that gobin does not). The other direction is expected: gobin also sees names of inlined functions, which gosym's function list does not.

The first version of this check never matched packages whose last path element contains a dot (`gopkg.in/yaml.v2`: gosym returns the linker-escaped `yaml%2ev2`), so it passed trivially for those symbols. The reviewer found this; it now unescapes them the same way gobin does, prints how many symbols were present per gosym and how many snapshot packages are linked, and exits non-zero on any mismatch, unreadable binary or missing section. Re-run on all 19 binaries: still 0 mismatches, with more symbols compared (for example loki 274 to 280 present, helm-diff 145 to 151).

## Found during validation, fixed here

alpine's `yq` (a PIE built with external linking) keeps its function table in a section named `.data.rel.ro.gopclntab`. It was reported as an unreadable Go executable (so Unknown, the safe direction). `gobin` now accepts that section name; yq reads with 12609 names.

## Limits

- Numbers come from the advisories and versions above, not from Trivy's findings.
- Only images pulled on 2026-12-26 were checked, with linux/arm64 manifests.
- Not covered by this validation: Go libraries without the exec bit, binaries that hide their section names, reflection or plugins.
