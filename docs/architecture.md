# Heimdall architecture

How Heimdall is put together as of December 2026 (`main` after #80). The
diagrams are [Mermaid](https://mermaid.js.org/) and render on GitHub. For what
each feature does and how to configure it, see the [README](../README.md); this
page shows how the parts connect.

1. [System context](#1-system-context): what Heimdall talks to
2. [Inside the operator](#2-inside-the-operator): controllers, runnables and packages
3. [One scan, step by step](#3-one-scan-step-by-step)
4. [Image lifecycle](#4-image-lifecycle): Active, Idle, Stale, Historical
5. [The UI and reviews](#5-the-ui-and-reviews)
6. [Build, release and rollout](#6-build-release-and-rollout)

## 1. System context

Two binaries ship in one image: the **operator** (`cmd/operator`) and the
optional **UI** (`cmd/ui`, chart value `ui.enabled`). They don't talk to each
other directly. All shared state lives in three cluster-scoped custom resources.

```mermaid
flowchart LR
    subgraph cluster["Kubernetes cluster"]
        pods["Pods, all namespaces<br/>(+ ReplicaSets, Jobs, CronJobs,<br/>ConfigMaps, Secrets, Nodes)"]
        subgraph ns["namespace heimdall"]
            op["heimdall operator<br/>Deployment, 1 replica<br/>:8080 metrics · :8081 probes"]
            pvc[("PVC: Trivy DB + cache<br/>~1.8 GB, +1.6 GB Java DB")]
            lease[("Lease heimdall-digest")]
            ui["heimdall-ui<br/>Deployment (optional) :8090"]
        end
        crds[("CRDs, cluster-scoped<br/>ImageInventory<br/>VulnerabilityReport<br/>VerdictOverride")]
        cfd["cloudflared<br/>tunnel connector"]
    end

    regs["Container registries<br/>pull secrets · ECR (IRSA) · GCR/AR (ADC)"]
    tdb["Trivy DB<br/>mirror.gcr.io → ghcr.io"]
    slack["Slack incoming webhook"]
    prom["Prometheus"]
    cfa["Cloudflare Access<br/>GitHub org login"]
    user(["Engineer"])

    pods -- watch --> op
    op <--> crds
    op --- pvc
    op --- lease
    op -- "pull manifests + layers" --> regs
    op -- "daily DB refresh" --> tdb
    op -- "alerts + daily digest" --> slack
    prom -- scrape --> op

    user --> cfa --> cfd -- "only allowed ingress<br/>(NetworkPolicy)" --> ui
    ui -- "read inventories/reports,<br/>create VerdictOverrides" --> crds
    ui -- "JWKS keys" --> cfa
    slack -. "links (slack.uiBaseUrl)" .-> user
```

| Resource | One per | Written by | Read by |
| --- | --- | --- | --- |
| `ImageInventory` | image digest | operator (pod controller: `spec`; scan controller: `status`) | operator, UI |
| `VulnerabilityReport` | image digest, owned by its inventory | operator (scan controller) | operator, UI |
| `VerdictOverride` | human review decision | UI | operator (applied at the next scan), UI |

The operator's ClusterRole reads pods, workloads, nodes and ConfigMaps, `get`s
Secrets on demand (never cached or watched) and fully manages its own CRDs.
The UI's ClusterRole can only read inventories and reports, create
`VerdictOverride`s and write Events. It has no Secret access.

## 2. Inside the operator

A single controller-runtime manager. Everything that writes runs on the
leader only. The Trivy DB download runs on every replica, so `/readyz` reflects
whether scans can actually run.

```mermaid
flowchart TB
    subgraph mgr["controller-runtime manager (cmd/operator)"]
        direction TB

        subgraph startup["Run once at startup"]
            legacy["LegacyCleanup<br/>(off / dry-run / delete)"]
            owners["OwnerBackfill"]
            supb["SupersedeBackfill<br/>(+ drop refs to gone pods)"]
        end

        subgraph inv["Inventory"]
            podc["PodReconciler<br/>pod → container digests,<br/>owners, sightings"]
            sweep["PodSweep<br/>every 10 min: prune refs<br/>to deleted pods"]
        end

        subgraph scan["Scanning"]
            isr["ImageScanReconciler<br/>'image-scanner'<br/>due? → scan → assess → store → alert"]
            stale["staleness<br/>grace window, Idle/Stale/<br/>Historical, SLA clock"]
        end

        subgraph alerts["Alerting"]
            batch["alert.Batcher<br/>quiet 2m / max 10m"]
            digest["DigestRunner<br/>daily at digest-time"]
            slackc["alert.SlackAlerter<br/>format · retry"]
        end

        dbr["Trivy DB fetcher<br/>(every replica) → /readyz"]
        metrics["Prometheus metrics"]
    end

    subgraph pkgs["internal packages used by the scan"]
        creds["registry.Chain<br/>ECR → GCR → pull secrets<br/>(+ fallback secrets)"]
        trivy["scanner.TrivyScanner<br/>Trivy library in-process,<br/>one scan at a time + cooldown"]
        ev["evidence.Engine<br/>false-positive checks"]
        rules["rules: config search ·<br/>secure-exec · platform ·<br/>Go symbols (govulndb, gobin) ·<br/>native linkage (elfdeps)"]
    end

    podc -- "create/update spec.pods" --> II[("ImageInventory")]
    sweep --> II
    supb --> II
    owners --> II
    legacy -- delete --> II
    II -- watch --> isr
    isr --> stale
    isr -- credentials --> creds
    isr -- "scan digest" --> trivy
    creds -. "auth for pulls" .-> trivy
    isr --> ev --> rules
    isr -- "write findings,<br/>status" --> VR[("VulnerabilityReport")]
    isr -- "read" --> VO[("VerdictOverride")]
    isr -- enqueue --> batch --> slackc
    batch -. "delivered / failed callbacks<br/>(clears alert-pending)" .-> isr
    digest -- "reads inventories + reports" --> VR
    digest --> slackc
    digest --- L[("Lease heimdall-digest")]
    isr --> metrics
```

Package map:

| Package | Role |
| --- | --- |
| `api/v1alpha1` | CRD types (`ImageInventory`, `VulnerabilityReport`, `VerdictOverride`) |
| `internal/controller` | Reconcilers, startup jobs, upgrade carry-over and supersede, overrides, metrics, daily digest |
| `internal/staleness` | Grace-window and Idle/Stale/Historical logic, SLA dates |
| `internal/registry` | Credential providers and the chain that picks one per image |
| `internal/scanner` | `Scanner` interface and the in-process Trivy implementation, DB management |
| `internal/evidence` | False-positive engine and its rules (image filesystem and config search, pod config search, platform, secure-exec, linkage, Go symbols) |
| `internal/govulndb`, `internal/gobin`, `internal/elfdeps` | Embedded Go vulnerability snapshot; Go binary and ELF readers used by the rules |
| `internal/alert` | Slack formatting, batching and the daily digest message |
| `internal/ui` | UI server: Access JWT check, CSRF, read views, review actions |

## 3. One scan, step by step

What `ImageScanReconciler` does when an inventory is due (never scanned, or
the interval has passed: 1h for Active and Idle images, 7d for Stale ones;
Historical images are not rescanned).

```mermaid
sequenceDiagram
    autonumber
    participant K as API server
    participant S as ImageScanReconciler
    participant C as registry.Chain
    participant T as Trivy (in-process)
    participant E as evidence.Engine
    participant B as Batcher / Slack

    K->>S: ImageInventory event or requeue
    S->>S: compute state (Active / Idle / Stale / Historical)<br/>and whether a scan is due
    S->>C: credentials for the image (pod pull secrets, ECR, GCR, fallback)
    S->>T: scan digest (one at a time, timeout, then cooldown)
    T-->>S: findings (OS packages + language deps)
    S->>E: assess findings covered by a rule
    E->>K: read pods, ConfigMaps, (Secrets), Nodes
    E-->>S: NotAffected / Affected / Unknown + evidence
    S->>K: list VerdictOverrides, apply human reviews
    S->>S: carry over findings already announced for an<br/>earlier digest of the same workload
    S->>K: write VulnerabilityReport (≤ 3000 findings),<br/>update ImageInventory status, mark alert-pending
    S->>B: enqueue new findings ≥ min severity<br/>(not To review, not Stale)
    B-->>S: delivered → clear alert-pending
```

## 4. Image lifecycle

`status.state` comes from when an image was last seen in a pod, not from pod
deletion. Periodic workloads (CronJobs, batch runners) disappear between runs,
so their images keep being scanned while they're Idle.

Historical isn't a separate `status.state` value: a Historical image stays
`Stale` and gets the `Historical` condition. The diagram draws it as its own
state because it behaves like one (no rescans, out of the metrics).

```mermaid
stateDiagram-v2
    [*] --> Active: first pod with this digest
    Active --> Idle: last pod gone
    Idle --> Active: seen again
    Idle --> Stale: unseen longer than the grace window<br/>(stale-after 30d, or 2× CronJob interval /<br/>observed cadence, or annotation)
    Stale --> Active: seen again
    Stale --> Historical: Stale for historical-after (90d),<br/>or a fixable CRITICAL/HIGH breached its SLA<br/>and the image wasn't seen since its SLA clock started
    Historical --> Active: seen again
    note right of Idle
        Scanned every scan-interval (1h).
        A newer digest of the same repository in the same
        workload marks the old report superseded.
    end note
    note right of Stale
        Rescanned every 7d. New findings
        go to the daily digest, not alerts.
    end note
    note right of Historical
        Kept as a record, not rescanned,
        left out of vulnerability metrics.
    end note
```

## 5. The UI and reviews

The UI never trusts the network: every request except `/healthz` needs a valid
Cloudflare Access JWT, and the NetworkPolicy admits only the tunnel connector.
A review is a `VerdictOverride`; the operator picks it up at the image's next
scan. Details: [ui-auth.md](ui-auth.md), [ui-views.md](ui-views.md),
[ui-actions.md](ui-actions.md).

```mermaid
sequenceDiagram
    participant U as Engineer
    participant A as Cloudflare Access
    participant UI as heimdall-ui
    participant K as API server
    participant OP as operator

    U->>A: open UI, log in with GitHub (org-restricted)
    A->>UI: request + Cf-Access-Jwt-Assertion
    UI->>UI: verify RS256 signature (JWKS), iss, aud, exp
    UI->>K: read from informer cache<br/>(inventories, reports, overrides)
    UI-->>U: overview, image, vulnerabilities, To review pages
    U->>UI: Confirm / Dismiss / Keep open (CSRF token)
    UI->>K: create VerdictOverride + audit Event
    Note over OP: next scan of that image
    OP->>K: apply the override to the report
```

## 6. Build, release and rollout

Every merge to `main` that changes what ships is released automatically; the
cluster only moves when the version bump in `k3s-cluster` is reviewed and
merged. See [Releases](../README.md#releases-continuous-delivery) and the
[Runbook](../README.md#runbook).

```mermaid
flowchart LR
    pr["Pull request"] --> ci["CI: lint · unit tests +<br/>coverage floor · generated code ·<br/>integration · Helm lint + flag check ·<br/>kind e2e"]
    ci -- "merge to main<br/>(shipping paths changed)" --> ver["next version from<br/>Conventional Commits"]
    ver --> build["build + push image<br/>linux/amd64 + linux/arm64<br/>ghcr.io/ulfhedinn-dev/heimdall"]
    build --> smoke["smoke: published image on<br/>amd64 + arm64, chart installs"]
    smoke --> rel["push chart to GHCR ·<br/>copy image + chart to Zot ·<br/>tag vX.Y.Z + GitHub release"]
    rel --> ren["Renovate PR in k3s-cluster<br/>(HelmRelease version)"]
    ren -- "reviewed + merged" --> flux["Flux upgrades Heimdall<br/>on highland (pulls from Zot)"]
```
