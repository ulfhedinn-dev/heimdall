# Heimdall UI: read views (stage 3)

All routes sit behind the Access JWT middleware (see ui-auth.md); only `/healthz` is open. All are `GET`, read-only, server-rendered with `html/template` (auto-escaping; evidence and titles are untrusted). No JavaScript; one embedded stylesheet at `/static/app.css`; CSP `default-src 'none'; style-src 'self'`.

| Route | Shows |
|---|---|
| `/` | Eliminated (retired) vs left to act on, per-image table with owners. Active images only; `?idle=1` adds Idle/Stale ones |
| `/vulnerabilities` | Open findings (not retired). Filters: `severity`, `fixable=yes\|no`, `sla=breached`, `state=Active\|Idle\|Stale`; `group=image\|workload\|namespace` |
| `/verdicts` | Retired, suggested and Unknown findings with rule, justification and evidence (`kind=unknown\|suggested\|retired`) |
| `/images/sha256:<digest>` | One image: inventory, SLA, workloads, scanner info, every finding |

Notes:
- Owners are top-level workloads (Deployment, StatefulSet, CronJob...) from `status.owners`, which the operator keeps while an image is Idle. Older inventories fall back to `spec.workloads` and `lastSeenWorkload`; images with none show as "unattributed".
- An Idle or Stale image is marked **superseded by** `<image>` when an owner of it now runs an Active image of the same repository. An Active image counts only the workloads running it now; if several Active images match, the one that sorts first by reference is named.
- The open-vulnerabilities page reports how many distinct top-level workloads are affected.
- Only counted images (scanned, not Historical) appear in the lists; image detail works for any digest.
- SLA is per image (`status.exposure.slaBreached`), not per finding.
- With `group=workload|namespace`, an image running in several workloads appears under each.
- Pages show at most 1000 findings and say so when truncated.
- Invalid filter values return 400; malformed digests return 404. Link URLs from scanner data are rendered only when http(s).
