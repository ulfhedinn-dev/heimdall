# Heimdall UI: actions (stage 4)

The only write the UI performs is **creating a `VerdictOverride`** (a *review*; see [terminology.md](terminology.md)). It never updates or deletes anything.

## Flow
1. A finding row offers the reviews that fit its status (buttons linking to `GET /override?digest=&vuln=&package=&decision=`):
   - **Confirm** (`decision=Accept`): on a **To review** finding; agrees with the check, so the finding is Dismissed.
   - **Keep open** (`decision=Reject`): on a To review or **Dismissed** finding; overrules the check, so the finding stays (or goes back to) To fix.
   - **Dismiss** (`decision=NotAffected`): on a **To fix** finding; marks it not affected yourself, with an OpenVEX justification. The server also accepts it on a To review finding, but the UI offers Confirm there.
2. The form says what the review does, the finding, the scope, and who it will be recorded as. It carries a CSRF token.
3. `POST /override` validates and creates the object, then redirects to `/review-log` (all reviews, expiry, expired ones marked).

## Protections
- **Auth**: same Access JWT middleware as every route; no identity means no form and no write.
- **Actor** is the verified `email (sub)` from the JWT. Any `actor` form field is ignored.
- **CSRF**: token = HMAC(per-process key, subject, expiry), bound to the caller, valid 2h, sent in the POST body (a query-string token is not read). Plus a same-origin check: `Origin` (or `Referer`) host must equal `Host`; `Sec-Fetch-Site`, when sent, must be `same-origin`; body must be `application/x-www-form-urlencoded`, max 16 KiB. A restart invalidates open forms (reload the form).
- **Cannot hide what you cannot see**: the finding (digest, vuln, package) must exist on the image's current report; a package is required, so a review never covers other packages. Each review is checked against the finding's live status (409 otherwise).
- **Dismissing is temporary**: Confirm and Dismiss require an expiry of 1 to 365 days (form default 30). Only Keep open may be open-ended. After expiry the check's result stands again.
- Reason 1..1024 characters is required.

## Audit
- The `VerdictOverride` itself: actor, reason, justification, expiry, creation time.
- A Kubernetes Event `VerdictOverrideCreated` on the override, and a structured log line. Rejected CSRF/origin attempts are logged with the actor.

## When it takes effect
The operator applies overrides while scanning, so a review takes effect at the image's next scan: within the scan interval (1h) for images in use, up to 7 days (`StaleScanInterval`) for images no longer running. Expiry has the same lag: a dismissed finding stays dismissed until the next scan. An immediate rescan was not added: it would need write access to `ImageInventory` (or an operator-side watch), which this stage deliberately avoids to keep the UI's RBAC to `verdictoverrides` only.

## RBAC the UI ServiceAccount needs (chart stage)
```yaml
- apiGroups: [heimdall.ulfhedinn.dev]
  resources: [imageinventories, vulnerabilityreports, verdictoverrides]
  verbs: [get, list, watch]
- apiGroups: [heimdall.ulfhedinn.dev]
  resources: [verdictoverrides]
  verbs: [create]            # the only write
- apiGroups: [""]
  resources: [events]
  verbs: [create, patch]     # audit Event
```
No Secrets access. `VerdictOverride` is cluster-scoped, so Events land in the `default` namespace.

## Deployment notes (chart stage)
- Run the UI with `replicas: 1` (or source the CSRF key from a Secret): the key is per process, so with several replicas a POST can hit a replica that did not issue the token and gets a 403.
- The same-origin check compares `Origin`/`Referer` host with `Host`. Make sure the tunnel/ingress passes the public hostname as `Host`; otherwise every POST is refused (fails closed).
- Known controller limit: two overrides for one finding created in the same second are tied by `creationTimestamp`; follow-up to make Keep open (Reject) win.
