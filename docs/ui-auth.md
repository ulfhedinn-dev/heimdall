# Heimdall UI: authentication

The UI (`heimdall-ui`, `cmd/ui`) trusts no network position. Every request
except `GET /healthz` must carry a valid Cloudflare Access JWT in the
`Cf-Access-Jwt-Assertion` header; anything else gets `401`.

## What the UI verifies
- RS256 signature against the team's keys (`<team domain>/cdn-cgi/access/certs`,
  cached for 1h; an unknown `kid` refetches. Fetch attempts, successful or not,
  happen at most once a minute, so a rotated key can be rejected for up to a
  minute. If the endpoint is down, known keys keep working for at most 24h
  after the last successful fetch, then verification fails closed).
  Unsigned tokens, other algorithms (including HS256 key confusion) and unknown
  keys are rejected.
- `iss` equals the team domain, `aud` contains a configured application AUD tag,
  `exp` is present and in the future (30s leeway), `sub` is present.
- Only the header is read. The `CF_Authorization` cookie is ignored.

The verified identity (`sub` and `email`) is attached to the request context
(`ui.IdentityFrom`) and is the only source of "who" for later audit records.

## How the GitHub org restriction is enforced
The JWT for a GitHub login carries the user's email, not their org membership,
so **org restriction lives in the Cloudflare Access policy, not in the UI**:

1. Zero Trust, Settings, Authentication: add GitHub as a login method.
2. Access, Applications: a self-hosted app for the UI hostname with the policy
   `Allow` / include `GitHub organization` = `ulfhedinn-dev`, and nothing else.
   No "Everyone", no email-domain include.
3. Copy the application's AUD tag and the team domain into the chart values
   (`--access-team-domain` / `HEIMDALL_UI_ACCESS_TEAM_DOMAIN`,
   `--access-audience` / `HEIMDALL_UI_ACCESS_AUDIENCE`).

Because the UI checks `aud`, a valid token for a *different* Access application
in the same team is rejected, so a permissive policy on another app cannot be
used to reach this one. The UI refuses to start without both settings.

Free tier: Cloudflare Zero Trust is free for up to 50 users; nothing here
needs a paid feature. The pod's NetworkPolicy (chart PR) additionally limits
ingress to the tunnel connector.

## Not covered here
GitHub login and org name are not in the JWT. If an audit record needs the
login, fetch `<team domain>/cdn-cgi/access/get-identity` with the user's
`CF_Authorization` cookie (stage 4).

## Deploy-time check
After wiring the Access policy, confirm with a GitHub account that is *not* in
`ulfhedinn-dev` that login is refused by Cloudflare, and that a request sent
straight to the Service (bypassing the tunnel) without a token gets `401`.

## Chart values
`ui.enabled=true` (default off) deploys the UI with `ui.access.teamDomain` and
`ui.access.audience` (both required; the render fails without them). The
Service is ClusterIP; point the Cloudflare tunnel at
`http://<release>-heimdall-ui.<namespace>:8090`. The NetworkPolicy admits only
pods matching `ui.networkPolicy.connector` (default: label
`app.kubernetes.io/name=cloudflared` in namespace `cloudflared`); adjust to
your connector. The UI's ServiceAccount can read ImageInventory and
VulnerabilityReport, create VerdictOverride (and Events), and cannot read Secrets.
