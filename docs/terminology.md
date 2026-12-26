# Terminology

Heimdall used to describe two ideas with seven words: what its automatic false-positive test concluded (*verdict*, *assessment*, *suggested*, *retired*, *eliminated*) and what a person decided (*decision*, *override*). *Unknown* meant both a test result and a severity. The UI, Slack and docs now use three terms, one per question:

| Question | Term | Values |
| --- | --- | --- |
| What should I do about this finding? | **Status** | **To fix** · **To review** · **Dismissed** |
| What did Heimdall's automatic test find? | **Check** | **Affected** · **Not affected** · **Inconclusive** |
| What did a person decide? | **Review** | **Confirm** · **Dismiss** · **Keep open** |

## Status

Every finding has exactly one status:

- **To fix**: upgrade the package, or wait for a fix. This covers findings no check covers, checks that found the vulnerable setup (Affected), checks that could not finish (Inconclusive), and findings a review kept open. They are alerted and counted.
- **To review**: the check says *not affected*, and it is waiting for a person to confirm it. In the default `suggest` mode the finding is still counted. It is not alerted right away; it is listed once in the daily digest instead.
- **Dismissed**: not affected, applied by the check (`auto` mode, auto rules or auto namespaces) or by a review. It is left out of alerts, severity counts and the SLA. It stays in the `VulnerabilityReport` with its evidence.

## Check

A check is one false-positive rule (`pgjdbc-CVE-2026-134842`, `go-symbols`, `platform-CVE-…`, …) run against one image. Its result is:

- **Affected**: the vulnerable setup was found, or could not be ruled out.
- **Not affected**: no trace of the vulnerable setup anywhere Heimdall can see. Carries an OpenVEX justification.
- **Inconclusive**: part of the evidence could not be inspected (a Secret, a PVC, an oversized archive, no running pod, …). The evidence lines say what blocked it.

*UNKNOWN* now only means a severity the scanner did not rate. The overview calls it "severity not rated".

## Review

A review is a person's call on one finding (one image, one CVE, one package):

- **Confirm**: agree with a check that says *not affected*. The finding becomes Dismissed. Offered on To review findings.
- **Dismiss**: mark a finding not affected yourself, with an OpenVEX justification. Offered on To fix findings.
- **Keep open**: overrule the check. The finding stays (or goes back to) To fix. Offered on To review and Dismissed findings.

Confirm and Dismiss must expire (1–365 days); Keep open may be open-ended. After a review expires, the check's result stands again. Reviews take effect at the image's next scan.

## UI pages

| Page | Old name | Shows |
| --- | --- | --- |
| `/` Overview | Overview | What to do now (to review, to fix, past SLA, dismissed), the top fixes, then counts and images |
| `/vulnerabilities` To fix | Open vulnerabilities | To fix findings, grouped by the upgrade that fixes them (`status=to-review` or `status=open` for the others) |
| `/to-review` To review | Verdicts (`/verdicts`) | Tabs: To review, Inconclusive, Dismissed |
| `/review-log` Review log | Decisions (`/overrides`) | Every review, newest first, expired ones marked |

The old paths redirect to the new ones, so links in older Slack messages keep working.

## API names (unchanged)

The CRDs keep their field names for compatibility. A rename would be a breaking `v1alpha2` with a migration, and is not planned yet.

| You read | Stored as |
| --- | --- |
| Check result | `VulnerabilityReport.spec.findings[].assessment` (`status`: `Affected`, `NotAffected`, `Unknown`) |
| Inconclusive | `assessment.status: Unknown` |
| To review | `assessment.status: NotAffected`, `applied: false`; counted in `summary.suggestedNotAffected` / `status.suggestedNotAffectedCount` |
| Dismissed | `assessment.status: NotAffected`, `applied: true`; counted in `summary.notAffected` / `status.notAffectedCount`; `eliminated.retired` in `/api/v1/summary` |
| Review | a `VerdictOverride` object; `assessment.rule: operator-override` once applied |
| Confirm | `spec.decision: Accept` |
| Dismiss | `spec.decision: NotAffected` (needs `spec.justification`) |
| Keep open | `spec.decision: Reject` |
| Check (rule) name | `assessment.rule`, flags `--false-positive-*`, metric `heimdall_image_findings_not_affected` |

Older reports may still carry evidence lines in the earlier words (`operator decision Accept by …`). New scans write `review Confirm by …` and `check overruled: <rule> said Not affected`.
