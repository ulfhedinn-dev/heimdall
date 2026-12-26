# Heimdall UI: read views (stage 3)

All routes sit behind the Access JWT middleware (see ui-auth.md); only `/healthz` is open. All are `GET`, read-only, server-rendered with `html/template` (auto-escaping; evidence and titles are untrusted). No JavaScript; one embedded stylesheet at `/static/app.css`; CSP `default-src 'none'; style-src 'self'`.

| Route | Shows |
|---|---|
| `/` | **What to do now**: to review, to fix, to fix past SLA, dismissed (each links to its list); **top fixes**: the 10 package upgrades that resolve the most severe and most findings; then open counts by severity and the per-image table with owners. Active images only; `?idle=1` adds Idle/Stale ones |
| `/vulnerabilities` | **To fix**. Filters: `status=to-fix` (default) `\|to-review\|open`, `severity`, `fixable=yes\|no`, `sla=breached`, `state=Active\|Idle\|Stale`; `group=fix` (default: one heading per upgrade, e.g. `Upgrade openssl 3.0.13 → 3.0.15`, upgrades first, then `No fix yet`) `\|image\|workload\|namespace\|none`. The old `verdict=` filter still works |
| `/to-review` | Tabs: **To review** (the check says not affected; Confirm or Keep open), **Inconclusive** (`?tab=inconclusive`; the check could not decide, still To fix), **Dismissed** (`?tab=dismissed`). Each row shows the check, its justification and its evidence |
| `/review-log` | Every review (VerdictOverride), newest first, expired ones marked |
| `/images/sha256:<digest>` | One image: inventory, SLA, workloads, scanner info, every finding |
| `/verdicts`, `/overrides` | Old names: 301 to `/to-review` (`kind=` mapped to `tab=`) and `/review-log` |

Every finding row has a **Status** column (To fix / To review / Dismissed) with the next step in words (`Upgrade pkg to 1.2.3.`, `No fix yet. …`, `The check says not affected. …`) and the review buttons that fit it, and a **Check** column (Affected / Not affected / Inconclusive, the check's name, the evidence folded in a `<details>`). See [terminology.md](terminology.md).

Notes:
- Owners are top-level workloads (Deployment, StatefulSet, CronJob...) from `status.owners`, which the operator keeps while an image is Idle. Older inventories fall back to `spec.workloads` and `lastSeenWorkload`; images with none show as "unattributed".
- An Idle or Stale image is marked **superseded by** `<image>` when an owner of it now runs an Active image of the same repository. An Active image counts only the workloads running it now; if several Active images match, the one that sorts first by reference is named.
- The To fix page reports how many distinct top-level workloads are affected.
- Only counted images (scanned, not Historical) appear in the lists; image detail works for any digest.
- SLA is per image (`status.exposure.slaBreached`), not per finding.
- With `group=workload|namespace`, an image running in several workloads appears under each.
- Pages show at most 1000 findings and say so when truncated.
- Invalid filter values return 400; malformed digests return 404. Link URLs from scanner data are rendered only when http(s).
