# Heimdall

> *"I see all. Nothing comes to pass that I do not watch."* — Heimdall, watcher of Asgard.

Heimdall is a small Kubernetes operator that keeps an inventory of every container image running on your cluster, scans each unique image digest for known CVEs with [Trivy](https://github.com/aquasecurity/trivy), stores the results as Kubernetes resources (`ImageInventory`, `VulnerabilityReport`), and posts newly found HIGH/CRITICAL vulnerabilities to Slack.

It is built for small clusters (it runs on Raspberry Pi): scans run one at a time with a pause between them.

[![CI](https://github.com/ulfhedinn-dev/heimdall/actions/workflows/ci.yml/badge.svg)](https://github.com/ulfhedinn-dev/heimdall/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

---

## What it does

- **Pod watcher**: watches every `Pod` cluster-wide (regular, init, sidecar and ephemeral containers) and takes each container's image **digest** from the pod status. Containers whose image hasn't been pulled yet are picked up once they have a digest.
- **Inventory**: keeps one cluster-scoped `ImageInventory` per unique digest, listing every pod that uses it. The record tracks `firstSeen` and `lastSeen` and the workload the image ran in. When the last pod is deleted the image is not dropped: it becomes **Idle** and keeps being scanned, because periodic workloads (CronJobs, batch runners, schedulers) vanish between runs but stay exposed. See [Idle and stale images](#idle-and-stale-images).
- **Scanner**: runs the Trivy library **in-process** (no `trivy` binary, no `exec`) against the registry, scanning OS packages and language dependencies. The result is one `VulnerabilityReport` per digest. For multi-arch images, the variant matching the operator's own architecture is scanned. Each digest is rescanned on an interval (default hourly), so new CVEs in the Trivy DB show up without a redeploy.
- **Alerts**: posts findings at or above a minimum severity (default HIGH) to a Slack incoming webhook. Only findings that weren't in the digest's previous report are sent. That state lives in the `VulnerabilityReport`, so restarts and rescans don't repeat old alerts. Image upgrades don't repeat them either: when a new digest of the same repository appears in the same workload (the same Deployment, CronJob, …, or a shared namespace when the owner is unknown), findings already announced for the earlier digest are carried over. They aren't announced again and keep their first detection, so an upgrade that doesn't fix a CVE doesn't restart its SLA. Only findings the upgrade introduced are alerted. Each message leads with what to do: findings are grouped by the package bump that fixes them (`Bump openssl 3.0.13 → 3.0.15 · fixes CVE-…`), with the SLA deadline (`Fix by Dec 30`, or `Overdue by 3 days`). Findings without a fix follow as `No fix yet`. The header names the workloads running the image and its state (Active, Idle, Stale). Alerts are batched: findings from all images scanned close together go out as one message, sent once no new image has been queued for `slack.batch.quiet` (default 2m) and at most `slack.batch.maxWait` (default 10m) after the first. In that message, a package bump that fixes the same CVEs in several images is one line naming those images. A failed post is retried with backoff; a report stays marked `alert-pending` until Slack accepts the message, so a restart re-announces anything undelivered. Findings **to review** (a false-positive check says *not affected* and is waiting for a person to confirm it), and findings on Stale images (not in use), aren't alerted immediately; they go to the **daily digest**. The digest is posted at `slack.digest.time` (default 08:00, `slack.digest.timezone`, default UTC) and lists fixes that are **overdue** or **due within 48 hours**, plus the to-review and stale-image findings first seen in the last day, with totals. To-review findings are listed once, when new, and counted in the totals until a review settles them; they are never listed as overdue. The digest isn't posted when those sections are empty. Heimdall records the last digest in a Lease (`heimdall-digest` in its namespace): the "new" sections cover everything since then, a digest missed while Heimdall was down is sent when it starts again, and a restart or leader change never sends the same day's digest twice. A failed post is retried once; after that, the next digest covers both days. With `slack.uiBaseUrl` set, the image and "+N more" link to its page in the [operator UI](docs/ui-views.md); CVE ids link to their advisory.
- **Metrics**: Prometheus metrics on `:8080/metrics` (see [Metrics](#metrics)).
- **Registry credentials**: images are pulled anonymously unless credentials are found:
  - the pod's `imagePullSecrets` (`kubernetes.io/dockerconfigjson` and `kubernetes.io/dockercfg`), read on demand
  - `*.dkr.ecr.*.amazonaws.com`: **ECR** via the AWS SDK (IRSA), when `--ecr-enabled` is set. *Unit-tested only; not yet verified against a real EKS cluster.*
  - `gcr.io`, `*.pkg.dev`: **GCR / Artifact Registry** via Google Application Default Credentials / Workload Identity. *Unit-tested only; not yet verified against a real GKE cluster.*

## Install (Helm)

The chart is published to GHCR as an OCI artifact. The GHCR packages are private, so `helm registry login ghcr.io` with a token that has `read:packages` first, and give the cluster a matching pull secret (`imagePullSecrets`):

```bash
kubectl create namespace heimdall
kubectl -n heimdall create secret generic heimdall-slack \
  --from-literal=url='https://hooks.slack.com/services/…'

helm install heimdall oci://ghcr.io/ulfhedinn-dev/charts/heimdall \
  --version 0.1.0 \
  --namespace heimdall \
  --set slack.existingSecret=heimdall-slack
```

Or from a checkout: `helm install heimdall ./chart/heimdall …`.

Without a Slack webhook, Heimdall still inventories and scans; alerts are simply disabled. `slack.webhookUrl` can be set directly instead of `slack.existingSecret`, but that puts the URL in your Helm values.

Useful chart values (see [`values.yaml`](chart/heimdall/values.yaml) for all):

| Value | Default | Purpose |
| --- | --- | --- |
| `slack.existingSecret` | `""` | Secret with the webhook URL under key `url` |
| `slack.minSeverity` | `HIGH` | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` |
| `slack.uiBaseUrl` | `""` | Public URL of the Heimdall UI; alerts link to it |
| `slack.batch.quiet` / `slack.batch.maxWait` | `2m` / `10m` | Batch alerts into one message; `quiet: 0s` sends one message per image immediately |
| `slack.digest.time` / `slack.digest.timezone` | `"08:00"` / `UTC` | Daily digest time (`"off"` disables it) and IANA time zone |
| `scan.intervalMinutes` | `60` | Rescan cadence per digest |
| `scan.cooldownSeconds` | `30` | Pause between consecutive scans |
| `scan.timeoutMinutes` | `10` | Upper bound per scan |
| `trivy.persistence.enabled` / `.size` | `true` / `6Gi` | PVC for the Trivy DB and cache; otherwise an `emptyDir`, and the DB is re-downloaded on every restart |
| `metrics.podAnnotations` | `false` | Add `prometheus.io/*` scrape annotations to the pod |
| `metrics.serviceMonitor.enabled` | `false` | Create a Prometheus Operator `ServiceMonitor` |
| `ecr.enabled` / `ecr.region` | `false` | ECR credential provider (see above) |
| `gcr.enabled` | `true` | Google credential provider (see above) |
| `falsePositives.mode` | `suggest` | `off`, `suggest` or `auto` (see [False positives](#false-positives)) |
| `falsePositives.inspectSecrets` | `false` | Also search the Secrets a container reads |

### On EKS (untested)

```bash
helm install heimdall oci://ghcr.io/ulfhedinn-dev/charts/heimdall --version 0.1.0 \
  --namespace heimdall --create-namespace \
  --set ecr.enabled=true \
  --set ecr.region=us-east-1 \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/heimdall-scanner
```

The IAM role must allow `ecr:GetAuthorizationToken`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` and `ecr:BatchCheckLayerAvailability`.

### On GKE (untested)

Annotate the service account with `iam.gke.io/gcp-service-account=<gsa>@<project>.iam.gserviceaccount.com`, bind it with Workload Identity, and grant the Google service account `roles/artifactregistry.reader`.

## Usage

```console
$ kubectl get imageinventories
NAME                       IMAGE                  RESULT       CRITICAL   HIGH   LASTSCAN   AGE
img-1f0c3a9e5b7d24c8e6a1   nginx:1.25.0           Vulnerable   20         266    12m        3h
img-8b2d4f6a0c1e3b5d7f9a   ghcr.io/org/api:v4.1   Clean        0          0      7m         3h

$ kubectl get vulnerabilityreports -l heimdall.ulfhedinn.dev/image-inventory=img-1f0c3a9e5b7d24c8e6a1 -o yaml
```

The short name `iinv` also works (`kubectl get iinv`).

## Custom resources

### `ImageInventory` (cluster-scoped)

One per unique image digest observed on the cluster.

```yaml
apiVersion: heimdall.ulfhedinn.dev/v1alpha1
kind: ImageInventory
metadata:
  name: img-1f0c3a9e5b7d24c8e6a1
spec:
  imageRef: nginx:1.25.0
  imageDigest: sha256:bb3a3f…
  pods:
    - namespace: web
      name: frontend-6b8f-abcde
      uid: 0d16f3f2-…
      containerName: nginx
      containerKind: container   # container | initContainer | ephemeralContainer
status:
  active: true
  scanResult: Vulnerable         # Pending | Clean | Vulnerable | Error
  criticalCount: 20
  highCount: 266
  mediumCount: 364
  lowCount: 314
  lastScannedAt: "2026-11-25T06:46:00Z"
  lastError: ""                  # set when scanResult is Error
```

### `VulnerabilityReport` (cluster-scoped)

Detailed findings for one digest, owned by its `ImageInventory`.

```yaml
apiVersion: heimdall.ulfhedinn.dev/v1alpha1
kind: VulnerabilityReport
metadata:
  name: report-1f0c3a9e5b7d24c8e6a1
  labels:
    heimdall.ulfhedinn.dev/image-inventory: img-1f0c3a9e5b7d24c8e6a1
spec:
  imageDigest: sha256:bb3a3f…
  imageRef: nginx:1.25.0
  scanner: trivy
  scannerVersion: v0.76.2
  vulnDBVersion: "2"
  findings:
    - vulnID: CVE-2024-1234
      severity: HIGH
      packageName: libxml2
      version: 2.9.14
      fixedIn: 2.9.15
      title: Heap buffer overflow in libxml2 …
      target: nginx:1.25.0 (debian 12.0)
      firstSeen: "2026-11-25T06:46:00Z"
status:
  generatedAt: "2026-11-25T06:46:00Z"
  summary: {critical: 20, high: 266, medium: 364, low: 314, unknown: 38}
```

Reports store at most 3000 findings, keeping the most severe, so they stay under etcd's object size limit. When findings are left out, the report gets a `heimdall.ulfhedinn.dev/truncated-findings` annotation with the count. The status summary always counts every finding.

## Idle and stale images

An image's `status.state` comes from when it was last seen, not from pod deletion:

- **Active**: a running pod uses it. A pod that has finished (phase `Succeeded` or `Failed`) does not count, see [Jobs and CronJobs](#jobs-and-cronjobs).
- **Idle**: no pod, but seen within the grace window. Scanned on the normal interval and counted in `heimdall_scans_total`, since it is expected to run again.
- **Stale**: no pod for longer than the grace window. Still listed with its findings, rescanned every `--stale-scan-interval` (7d), and its scans are counted in `heimdall_stale_scans_total`, not `heimdall_scans_total`. Scan failures are still recorded on the inventory (`lastError`).

The grace window is the longest of `--stale-after` (default 30d), `--grace-multiplier` (2) times the schedule interval of the owning CronJob, and 2 times the longest gap between the last runs Heimdall saw (any workload kind, at least 3 runs), capped at `--max-stale-after`. To set it yourself, annotate the pod template:

```yaml
metadata:
  annotations:
    heimdall.ulfhedinn.dev/stale-after: 90d   # or 36h, or "never"
```

### Jobs and CronJobs

Kubernetes keeps finished Job pods around as job history, so Heimdall does not treat them as running. When a pod reaches `Succeeded` or `Failed` it is recorded as a sighting: `status.lastSeen` becomes the time the pod finished, the run is added to the sightings used for the observed cadence (once per run, not per reconcile), and the owner is kept in `status.owners` and `lastSeenWorkload`. Then the pod leaves `spec.pods`. Once no running pod is left the image is **Idle**, as if the pod had been deleted. Pending and Running pods (including ones whose containers restart) still count as running. Existing inventories held only by finished pods become Idle when those pods are next reconciled, which happens when the operator starts. At startup Heimdall also drops references to pods that no longer exist (a pod deleted while the operator was down never sent its delete event), then marks superseded reports.

- **CronJobs** stay Idle between runs. The grace window is the longest of `--stale-after`, `--grace-multiplier` times the CronJob's schedule interval, and the multiplier times the observed cadence, so a monthly CronJob is Idle (and keeps showing in the digest's overdue list) and only goes Stale after about two intervals without a run. The CronJob is found through the Job, and by the Job's name if the Job was already garbage collected.
- **Upgrades.** When the next run uses a newer image of the same repository, the earlier image is marked superseded as soon as that run is seen, whether it is still running or already finished, and its findings stop being reported as overdue. The newer image has to share a workload (the CronJob) with the old one and have started a run after it (judged by the sightings, not `lastSeen`).
- **One-off pods** (bare pods, or Jobs without a CronJob, with fewer than 3 runs) go Stale after `--stale-after`, counted from when they finished.

**Age-out.** A stale image is marked historical (`Historical` condition; its series leave `heimdall_image_vulnerabilities`) after `--historical-after` (90d) unseen. Seeing it again restarts that timer. It is marked historical sooner if a fixable CRITICAL (`--sla-critical`, 7d) or HIGH (`--sla-high`, 30d) finding breached its SLA without the image being seen since the SLA timer started. `status.exposure.slaStartedAt` is never reset. Historical images stay as records and are not rescanned.

**Upgrading.** Existing inventories are backfilled on first reconcile: `lastSeen` comes from the last scan (or creation time) for images without pods. Images that were inactive but are inside the grace window become Idle and are scanned again, so expect a one-time burst of rescans after the upgrade (`--scan-cooldown` spaces them out).

Notes: an override must be between 1h and 3650d (or `never`); anything else is ignored. The longest gap among the last 8 runs sets the observed cadence, so one long outage raises the grace window to twice that gap (up to the cap). Heimdall now also watches Jobs, ReplicaSets (metadata only) and CronJobs cluster-wide to find the owning workload.

## False positives

Scanners report every image that ships a vulnerable library version, whether or not the application can reach the vulnerable code. Heimdall's aim is to **dismiss findings that provably don't apply**, so the ones left are worth acting on.

Words used here (see [docs/terminology.md](docs/terminology.md)): every finding has one **status** that says what to do (**To fix**, **To review**, **Dismissed**). A **check** is Heimdall's automatic test; a **review** is a person's call (**Confirm**, **Dismiss**, **Keep open**). The CRD fields keep their older names (`assessment`, `VerdictOverride`, `Accept`/`Reject`/`NotAffected`).

A check (false-positive rule) describes the configuration a CVE needs. After each scan, Heimdall looks for that configuration and records the check result on the finding (`assessment`), with its evidence:

- **Not affected** (`NotAffected`): no trace of the vulnerable configuration anywhere Heimdall can see. OpenVEX justification included.
- **Affected**: the configuration is referenced somewhere, so it can't be ruled out. This is the scanner's normal result.
- **Inconclusive** (`Unknown`): some of the evidence could not be inspected. For example:
  - the container reads a Secret and Secret inspection is off;
  - it mounts a PVC, hostPath, NFS, CSI or Vault-injected volume, or an emptyDir that another container (e.g. an init container) also mounts;
  - it uses a config service (Spring Cloud Config, Kubernetes, Consul or Vault);
  - an archive is too large or too deeply nested;
  - an earlier image search failed (retried after 6 hours);
  - no pod is running.

Where it looks:

- **Image config**: the entrypoint, cmd, shell, env, working directory and healthcheck the image runs with when the pod doesn't override them.
- **Image filesystem**: every regular file. Archives and compressed files are recognised by their content, not their name, and searched inside, nested up to 5 levels: zip (jar, war, ear, zip …, including executable jars with a prepended launch script), tar, gzip, bzip2, xz and zstd. Some content is reported as a gap instead:
  - xz and zstd streams that need more than 64 MiB of decoder memory;
  - formats Heimdall can't search (7z, rar, lz4, lzip, `.Z`);
  - zip data appended to files that don't look like archives. Deleted files (whiteouts) are skipped. Only the vulnerable library's own classes are excluded; resources at the same path, such as an application's `org/postgresql/driverconfig.properties`, are searched. The result is cached per digest, because the content never changes.
- **Pods running the image**: container command, args, env, exec probes (liveness, readiness, startup), lifecycle hooks (postStart, preStop), and the ConfigMaps it reads through `env`, `envFrom` or volume mounts. Pod labels and annotations are searched when they are exposed through the Downward API. With `falsePositives.inspectSecrets` it also searches the Secrets it reads. Evidence names the key, never the value.

It does not see values assembled at runtime (string building, reflection), configuration fetched from services it doesn't detect, or server-side settings.

**Native library linkage** (rules `linkage-*`, flag `--false-positive-linkage`, on by default). For a CVE in a shared library (OpenSSL's QUIC stack, zlib's gz file API, musl's `regcomp`, the Samba and ldb libraries) Heimdall reads every ELF file of the scanned platform's image once (one file at a time, spooled and deleted) and every other file as text. A finding is **affected** when an executable reaches the library through `DT_NEEDED`, any ELF file imports an entry point of a feature-scoped CVE, or a pod's command, args or environment names a program of the package. It is **unknown** when the library or an entry point is named as data (dlopen, dlsym, exec by name: in ELF data, scripts, config files or the image config), when a library that links it is not reached by any executable (a plugin loaded by name), when a scripting runtime is present and any application file uses FFI (`ctypes`, `find_library`, `ffi_lib`, JNA), when a runtime has bindings to the library, when build tools are present next to unsearched headers, for every static executable (musl only), or when a file could not be read, a limit was hit, or a node runs another platform. Otherwise it is **not affected**. ELF files are parsed from the program headers the loader uses and cross-checked against the section headers; anything that disagrees (edited, packed, 32-bit, overlapping segments) is unreadable and makes the verdict unknown. Package databases, documentation, headers and the loader cache are searched only for FFI markers, and the standard libraries of Python (`/usr/lib/python3.N/`, also under `/usr/local` and `lib64`), Perl (`/usr/share/perl/N`, `/usr/lib/<arch>/perl/N`, `perl5/core_perl`, `/usr/lib/perl5/N`) and Ruby (`/usr/lib/ruby/N`) not at all (they name every library and hold the FFI machinery; site-packages, dist-packages, vendor, site and gem directories, and Debian's `/usr/lib/python3/` and `/usr/share/perl5/`, are searched); the evidence says how many files were skipped. For the Samba rule, libraries named like the package's own (directly in a system library directory) and files in its own plugin directories (`/usr/lib64/ldb2/`, `.../samba/`) are not treated as plugins loaded by name. It can't see static or vendored copies of a library, names built at runtime, names inside compressed archives, or programs started by a person in the container. **The library and symbol tables (`internal/evidence/linkage.go`) are not yet verified against the advisories, so a not-affected verdict from them is shown for review and never applied automatically, even in auto mode.** Measure the rules on real images with `go run ./hack/linkagecheck -platform linux/arm64 IMAGE...`.

**Go symbol reachability** (rule `go-symbols`, flag `--false-positive-go-symbols`, on by default; a *not affected* result goes to review unless the mode or `--false-positive-auto-rules` applies it). For a Go CVE in the standard library or a module, Heimdall reads every executable ELF file in the image (one at a time, spooled to a temp file and deleted), takes the Go version and modules from its build info and the function names linked into it from `.gopclntab`, and compares them with the symbols the [Go vulnerability database](https://vuln.go.dev) names for that CVE. The database is an embedded snapshot (`internal/govulndb`, regenerated with `go run ./hack/govulndb`), so there is no extra network access. It works like `govulncheck -mode=binary`, with no call graph:

- **Not affected**: at least one executable was built with the vulnerable version, every such executable was read, and none links any listed symbol. The evidence lists each executable and how many symbols were checked.
- **Affected**: any listed symbol (or any function of a package the advisory names whole) is linked in any executable built with the vulnerable version.
- **Inconclusive**: the advisory has no symbol list; an executable could not be read, has no readable build info but Go function tables, or has names that look obfuscated; an executable is over `--false-positive-go-max-binary-mib` (256) or the image over `--false-positive-go-max-image-mib` (1024); no executable carries the version; a pod runs on a platform other than the scanned one; or no pod is running. A CVE the snapshot doesn't know gets no check.

Not covered: code loaded through plugins or reflection, cgo, functions inlined and optimised away entirely, other languages in the image.

**Modes** (`falsePositives.mode`, flag `--false-positive-mode`):

| Mode | A *not affected* check result |
| --- | --- |
| `suggest` (default) | The finding is **To review**: still counted, but not alerted immediately; it is listed in the daily digest and on the UI's To review page, where a person can Confirm it or Keep it open. If the check later finds it affected, it is alerted. |
| `auto` | The finding is **Dismissed**. It stays in the `VulnerabilityReport` with its evidence, but it is not alerted, not counted per severity or in `heimdall_image_vulnerabilities`, and not subject to the SLA. |
| `off` | Checks don't run. |

In suggest mode, `falsePositives.autoRules` (rule IDs) and `falsePositives.autoNamespaces` dismiss findings directly for those rules, or for images whose pods all run in those namespaces. If a dismissed finding later becomes Affected or Inconclusive (new config, new pod), it is alerted as new.

```console
$ kubectl get vulnreport report-1f0c… -o jsonpath='{.spec.findings[?(@.vulnID=="CVE-2026-134842")].assessment}'
{"status":"NotAffected","applied":true,"rule":"pgjdbc-CVE-2026-134842","ruleVersion":1,
 "justification":"vulnerable_code_cannot_be_controlled_by_adversary",
 "evidence":["no reference to preferQueryMode=simple (patterns preferquerymode, prefer_query_mode)",
             "image: 412 files and 9861 archive entries searched; org/postgresql/, META-INF/maven/org.postgresql/ excluded",
             "pods: command, args, env and 2 ConfigMap(s) of web/api-7d9/api; 1 Secret(s) searched", "not covered: …"]}
```

Checks shipped:

| Rule | CVE | Rules out |
| --- | --- | --- |
| `pgjdbc-CVE-2026-134842` | CVE-2026-134842, `org.postgresql:postgresql` < 42.7.15 (SQL injection) | `preferQueryMode=simple`: no `preferQueryMode` / `PREFER_QUERY_MODE` in the application's files, classes, image config or pod config |
| `busybox-wget-CVE-2026-124747` | CVE-2026-124747, busybox (`busybox`, `busybox-binsh`, `ssl_client`): heap overflow in wget's FTP resume | busybox wget runs at all: the word `wget` appears nowhere in the image (files, archives, image config) or the pods' config. Whole word, case-sensitive: `wgetch` (ncurses), `WGET` and Go format strings joined to the next string (`%wget records`) don't count; any other mention, including GNU wget or a comment, is Affected |
| `busybox-httpd-CVE-2026-140044` | CVE-2026-140044, busybox: httpd serves its working directory without a configured document root | busybox httpd runs at all: the word `httpd` appears nowhere, other than in the mime.types paths Go and Python read (`/etc/httpd/conf/mime.types`, `/etc/httpd/mime.types`) |
| `secureexec-CVE-2026-136270` | CVE-2026-136270, glibc (`libc6`, `libc-bin`, `locales`, `glibc`): privilege escalation in AT_SECURE programs through `OUTPUT_CHARSET` | a program that gains privileges at exec. Not affected when every container running the image sets `allowPrivilegeEscalation: false` (setuid, setgid and file capabilities then give nothing), or when the image (for the scanner's platform, which the pods' nodes must match) has no setuid, setgid or `security.capability` file and no container mounts a volume that could bring one in (anything but ConfigMap, Secret, Downward API, projected and emptyDir). Otherwise the evidence names the containers to set `allowPrivilegeEscalation: false` on |
| `platform-CVE-2026-31789` | CVE-2026-31789, OpenSSL (`libcrypto3`, `libssl3`, `libssl3t64`, `openssl`): heap overflow on 32-bit platforms only | every node a pod runs on reports a 64-bit architecture, the image resolved for that node's platform (not the index) has a 64-bit config architecture, and every `libcrypto.so*`/`libssl.so*` in it is ELFCLASS64. Any 32-bit signal (an armhf image on an arm64 node) is Affected; an unresolved node, platform or library is Inconclusive |
| `platform-CVE-2026-39836` | CVE-2026-39836, Go `stdlib` `net`: panic on a NUL byte on Windows only | every node and the image resolved for its platform are the same, non-Windows OS |

The busybox checks skip busybox's own files, which name every applet without running one: the busybox binaries (`/bin/busybox` etc., exact paths) and `/usr/bin/ssl_client`, Alpine's applet list (`/etc/busybox-paths.d/`), the package databases and index caches (`/lib/apk/db/`, `/var/cache/apk/`, `/var/lib/dpkg/`, `/var/lib/apt/lists/`, rpm), and documentation (`/usr/share/doc`, `man`, `info`). They can't see commands typed into a shell in the container (`kubectl exec`), commands a program receives at runtime from users or jobs (CI runners, admin consoles), or applets started under another name. The secure-exec check reads only tar headers (mode bits and the `security.capability` PAX record), once per digest. It can't see privileges gained through a security module (SELinux or AppArmor transitions) or executables the application fetches and runs itself. On highland, the cloudflared and zot images have no such file; promtail, clickhouse and actions-runner ship setuid `su`, `passwd`, `mount` …, and no pod sets `allowPrivilegeEscalation: false` yet.

Validated on 14 images from highland with `go run ./hack/rulecheck IMAGE...`: the Flux controllers, Traefik, kured and k3s-upgrade images are clean in the image (kustomize-controller's `git` mentions `instaweb.httpd`). Toolbox and Python images (alpine/k8s, k8s-sidecar, clickhouse, grafana) stay Affected.

Platform rules read each pod's Node (`nodes: get`, on demand) and need the image for the node's platform in the registry. The affected platforms are a reviewed table in `internal/evidence/platform.go`, each entry with its advisory link.

Cost:
- An image is pulled a second time, once per digest and operator restart, and only when one of its findings is covered by a rule.
- Searches run one at a time. Waiting for a slot counts toward the scan timeout, so a slow image can't hold up others for longer than that.
- Archives over 16 MiB are spooled to `/tmp/heimdall-evidence`, which is cleared at startup. That's at most 512 MiB for the outer archive plus 256 MiB per nesting level.

## Metrics

Besides the standard controller-runtime metrics:

| Metric | Type | Labels |
| --- | --- | --- |
| `heimdall_scans_total` | counter | `result` = `success` \| `error` (active and idle images only) |
| `heimdall_stale_scans_total` | counter | `result` = `success` \| `error` (stale images) |
| `heimdall_images` | gauge | `state` = `active` \| `idle` \| `stale` \| `historical` |
| `heimdall_scan_duration_seconds` | histogram | |
| `heimdall_alerts_total` | counter | `result` = `sent` \| `error` |
| `heimdall_digest_total` | counter | `result` = `sent` \| `skipped` \| `error`: daily digest runs |
| `heimdall_image_vulnerabilities` | gauge | `inventory`, `image`, `severity` (dismissed findings are left out) |
| `heimdall_image_findings_not_affected` | gauge | `inventory`, `image`, `applied` = `true` (dismissed) \| `false` (to review) |
| `heimdall_evidence_image_inspections_total` | counter | `result` = `success` \| `error` (image searches for false-positive rules) |

## Architecture

```mermaid
flowchart LR
    pods["Pods<br/>(all namespaces)"] -- watch --> podc["Pod reconciler<br/>+ sweep"]
    podc --> inv[("ImageInventory<br/>one per digest")]
    inv --> scan["Scan reconciler<br/>one scan at a time"]
    scan -- credentials --> reg["Registries<br/>pull secrets / ECR / GCR"]
    scan -- scan --> trivy["Trivy library"]
    scan -- assess --> ev["False-positive checks"]
    scan --> rep[("VulnerabilityReport")]
    scan -- new findings --> batch["Batcher"] --> slack["Slack"]
    digest["Daily digest"] --> slack
    ui["heimdall-ui<br/>(Cloudflare Access)"] -- reads --> rep
    ui -- reviews --> vo[("VerdictOverride")] -- next scan --> scan
```

See **[docs/architecture.md](docs/architecture.md)** for the full set of diagrams: system context, the operator's controllers and packages, a scan step by step, the image lifecycle, the UI review flow, and the release pipeline.

## Configuration (operator flags)

| Flag | Env | Default | Purpose |
| --- | --- | --- | --- |
| `--metrics-bind-address` | | `:8080` | Prometheus metrics endpoint |
| `--health-probe-bind-address` | | `:8081` | `/healthz` and `/readyz` |
| `--leader-elect` | | `false` | Leader election (for multiple replicas) |
| `--scan-interval` | | `1h` | Rescan cadence per digest |
| `--scan-timeout` | | `10m` | Upper bound per scan |
| `--scan-cooldown` | | `30s` | Pause between consecutive scans |
| `--stale-after` | | `720h` | Base grace window before an unused image is stale |
| `--max-stale-after` | | `8760h` | Cap on a computed grace window |
| `--grace-multiplier` | | `2` | Grace as a multiple of schedule interval or observed cadence |
| `--stale-scan-interval` | | `168h` | Rescan cadence for stale images |
| `--historical-after` | | `2160h` | Stale this long before leaving the vulnerability metrics |
| `--sla-critical` / `--sla-high` | | `168h` / `720h` | CVE-resolution SLA for fixable findings |
| `--scan-concurrency` | | `1` | Inventory records reconciled in parallel; Trivy scans always run one at a time |
| `--slack-webhook-url` | `HEIMDALL_SLACK_WEBHOOK` | | Slack incoming webhook URL; empty disables alerts |
| `--min-severity` | `HEIMDALL_MIN_SEVERITY` | `HIGH` | Minimum severity for alerts |
| `--ui-base-url` | `HEIMDALL_UI_BASE_URL` | | Heimdall UI URL for links in alerts; empty means no links |
| `--alert-batch-quiet` / `--alert-batch-max-wait` | | `2m` / `10m` | Alert batching windows; quiet `0` disables batching |
| `--digest-time` / `--digest-timezone` | `HEIMDALL_DIGEST_TIME` / `HEIMDALL_DIGEST_TIMEZONE` | `08:00` / `UTC` | Daily digest time (`off` disables it) and time zone |
| `--trivy-cache-dir` | `TRIVY_CACHE_DIR` | `/var/cache/heimdall/trivy` | Trivy DB and cache |
| `--trivy-offline` | `TRIVY_OFFLINE` | `false` | Skip DB updates (needs a pre-populated cache) |
| `--ecr-enabled` | `HEIMDALL_ECR_ENABLED` | `false` | ECR credential provider |
| `--ecr-region` | `AWS_REGION` | *(from image hostname)* | Override the ECR region |
| `--gcr-enabled` | | `true` | Google credential provider |
| `--false-positive-mode` | `HEIMDALL_FALSE_POSITIVE_MODE` | `suggest` | `off` \| `suggest` \| `auto` |
| `--false-positive-auto-rules` | | | Rule IDs applied even in suggest mode |
| `--false-positive-auto-namespaces` | | | Namespaces where a not-affected check result dismisses the finding in suggest mode |
| `--false-positive-read-secrets` | | `false` | Search Secrets a container reads |
| `--false-positive-go-symbols` | | `true` | Go symbol reachability rule (embedded vulnerability snapshot) |
| `--false-positive-linkage` | | `true` | Native library linkage rules (reads the image's ELF files once per digest; verdicts are never applied automatically until the table is verified) |
| `--false-positive-go-max-binary-mib` | | `256` | Executables larger than this are not read (finding stays Unknown) |
| `--false-positive-go-max-image-mib` | | `1024` | Most executable bytes read per image |

## Known limitations (v0.1)

- **First scan alerts on everything.** When Heimdall is first installed, and whenever a new digest appears outside a workload that already ran the same repository, all of that digest's findings at or above the minimum severity are sent. With batching these arrive as a few messages, each showing up to 8 package groups (the rest are in the UI).
- **The daily digest repeats overdue fixes every day** until they are fixed. Findings first seen while an image is Stale go to the digest, and are alerted when the image is in use again.
- **Upgrade carry-over is a heuristic.** When neither version's top-level owner is known (bare pods), two different apps built from the same image repository in one namespace count as the same workload, so a finding announced for one isn't alerted for the other. Findings stored while alerts were disabled (no Slack webhook) count as announced: enabling alerts later doesn't announce them for that digest or its upgrades. Both are visible in the UI and the metrics.
- Pods deleted while Heimdall isn't running stay listed in their `ImageInventory` until another pod using the same digest changes.
- Trivy's vulnerability DB is large: about 1.8 GB on disk, refreshed daily. Scanning Java images adds the Java DB, about 1.6 GB, refreshed every few days. Both are downloaded from `mirror.gcr.io` (falling back to `ghcr.io`), so Heimdall needs internet access, or a pre-populated cache plus `--trivy-offline`.
- Only Slack is supported as an alert destination.
- Single replica; leader election exists but multi-replica operation isn't tested.

## Development

```bash
make all                # fmt, vet, lint (golangci-lint v2), test, build
make test               # unit tests (race detector on)
make smoke IMAGE=nginx:1.25.0   # one real Trivy scan through Heimdall's scanner
make e2e                # full end-to-end test in a throwaway kind cluster (docker + kind)
make generate manifests # regenerate deepcopy code and the chart CRDs from api/
make docker-build IMAGE_TAG=dev
make helm-lint
```

### Releases: continuous delivery

Every pull request runs CI (GitHub Actions): lint, unit tests, a generated-code check, Helm lint and the kind end-to-end test. Pushes to `main`, `release/**` and `hotfix/**` and version tags run it too.

**Every merge to `main` that passes CI and changes what ships is released.** Merges that only touch docs (top-level `*.md`, `docs/`), CI and repo config (`.github/`, `renovate.json`, `.golangci.yml`, `.gitignore`, `LICENSE`), tests (`*_test.go`, `hack/e2e.sh`, `hack/smoke/`) or the release scripts (`hack/next-version.sh`, `hack/mirror-to-zot.sh`) don't cut a release: there is nothing new in the image or chart, and each release becomes a `k3s-cluster` PR to approve. The next release that does ship includes them. This is decided by changed paths, not by commit type, so a `chore(deps):` Dockerfile bump still releases. The version comes from the [Conventional Commits](https://www.conventionalcommits.org/) since the last tag ([`hack/next-version.sh`](hack/next-version.sh)). With squash merges, use the PR title:

| Commit | Release |
| --- | --- |
| `feat!: …` / `BREAKING CHANGE:` footer | major (`1.4.2` → `2.0.0`) |
| `feat: …` | minor (`1.4.2` → `1.5.0`) |
| anything else (`fix:`, `chore:`, `docs:` …) | patch (`1.4.2` → `1.4.3`) |

A release builds and pushes `ghcr.io/ulfhedinn-dev/heimdall:X.Y.Z` (plus `X.Y`, `latest` and `sha-…`) for `linux/amd64` and `linux/arm64`. It also pushes the chart, versioned `X.Y.Z`, to `oci://ghcr.io/ulfhedinn-dev/charts/heimdall`, tags the commit `vX.Y.Z` and creates a GitHub release. Nobody edits versions by hand.

The same image tags and chart are then copied to the owner's Zot registry (`registry.ulfhedinn.net/heimdall`, `oci://registry.ulfhedinn.net/charts/heimdall`) by [`hack/mirror-to-zot.sh`](hack/mirror-to-zot.sh), which is what the highland cluster pulls. This needs the `ZOT_PUSH_PASSWORD` repository secret (Zot user `publisher`). Zot sits behind a Cloudflare tunnel that rejects request bodies over 100 MB, so layers are uploaded in 50 MB chunks. The `publisher` user can only write to the `heimdall` and `charts/heimdall` repositories (Zot `accessControl` in `k3s-cluster`, `infrastructure/registry/helmrelease-zot.yaml`).

**Out-of-band / hotfix release:** branch from the release tag (`git switch -c hotfix/1.4.x v1.4.2`), fix, push, then push a tag `v1.4.3` on that branch. CI publishes that exact version.

### Runbook

**Rolling out to highland.** The cluster runs the chart version pinned in `k3s-cluster` (`infrastructure/heimdall/helmrelease.yaml`). Renovate opens a PR there for each new release; once it's reviewed and merged, Flux upgrades Heimdall. Nothing reaches the cluster without that PR.

**Rolling back.** Open a `k3s-cluster` PR that sets the HelmRelease `version` back to the previous release (or revert the bump PR), and merge it after review. Flux then downgrades the release. Older versions stay in Zot (`regctl tag ls registry.ulfhedinn.net/heimdall`). The CRDs are part of the chart templates (with `helm.sh/resource-policy: keep`), so a rollback also restores the older CRD schema. The API server then prunes fields that only the newer version knows about, right away and on reads too. A CRD that only the newer version added is left behind, with its objects. Don't roll back across a change of CRD storage version. To roll back the code too, revert the commit on `main`; that releases a new patch version.

**Zot copy failed after the GHCR push.** The `release` job stops before creating the tag and GitHub release, so version X.Y.Z isn't released and highland, which pins a released version, is unaffected. GHCR already has the image and chart X.Y.Z, and its moving tags (`X.Y`, `latest`, `sha-…`) may already point at the new image. Zot may have some of the copies.
1. Check why it failed. A missing `ZOT_PUSH_PASSWORD` has its own error. HTTP 413 means a body went over the tunnel limit. 401/403 is a credential or `accessControl` problem; 5xx or timeouts mean Zot or the tunnel is down (check `https://registry.ulfhedinn.net/v2/`).
2. **Only re-run the failed job if it is still the newest run on `main`** (nothing merged since). A re-run reuses the old commit and the version it computed, re-pushes the chart, copies again (idempotent, digests verified), then tags and releases.
3. **If anything has been merged since, don't re-run the old job.** The newer run publishes the newer commit. If the bump level is the same (a `fix:` after a `fix:`), it uses the same X.Y.Z. A `feat:` gives X.(Y+1).0 and X.Y.Z is skipped. Re-running the old job after that would overwrite the published X.Y.Z chart on GHCR and Zot with the older chart, paired with whichever image X.Y.Z now is. Run before the newer one finishes, it would tag the older commit instead. It can also cancel a newer pending `main` run, because both share one concurrency group. If the newer run fails too, fix the cause and re-run *that* one.
4. If Zot stays down, the cluster keeps running the version it has. To copy by hand later (still only for the newest run), log in to both registries with `regctl` (Zot user `publisher`) and run `SRC=ghcr.io/ulfhedinn-dev DST=registry.ulfhedinn.net VERSION=X.Y.Z EXTRA_TAGS="X.Y latest" hack/mirror-to-zot.sh`. For a hotfix-tag release, use `EXTRA_TAGS="X.Y"`; CI doesn't move `latest` for those. Then re-run the job to create the tag and release.

**Scanner stopped.** Prometheus on highland alerts when Heimdall hasn't completed a successful scan for longer than its rescan interval allows, when scans keep failing, when it can't post findings to Slack, or when its metrics endpoint disappears (rules in `k3s-cluster`). Check `kubectl -n heimdall logs deploy/heimdall`. Trivy DB download failures (network, or `mirror.gcr.io` throttling) and an `OOMKilled` pod on large images are the usual causes.

## Project layout

```
heimdall/
├── cmd/operator/            # operator entrypoint
├── cmd/ui/                  # UI entrypoint (optional, same image)
├── api/v1alpha1/            # CRD Go types + generated deepcopy
├── internal/
│   ├── controller/          # Pod + ImageScan reconcilers, metrics
│   ├── registry/            # Credential providers (pull secrets / ECR / GCR)
│   ├── scanner/             # Scanner interface + Trivy implementation
│   ├── evidence/            # False-positive rules: image + pod config search
│   ├── alert/               # Slack alerts, batching, daily digest
│   └── ui/                  # UI server: Access auth, views, review actions
├── chart/heimdall/          # Helm chart (CRDs generated from api/)
├── hack/                    # e2e test, CRD generation, smoke scan, Zot copy
├── Dockerfile               # Distroless, multi-arch
└── .github/workflows/ci.yml # Lint, test, e2e, build, push to GHCR, release
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
