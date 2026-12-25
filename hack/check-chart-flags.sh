#!/usr/bin/env bash
# Fails if the chart renders an operator flag that cmd/operator/main.go does not
# define (for example after a flag is renamed in the binary). Renders the chart
# with every optional flag switched on so each template branch is covered.
set -euo pipefail
cd "$(dirname "$0")/.."

defined=$(grep -oE 'flag\.[A-Za-z0-9]+Var\(&cfg\.[A-Za-z0-9]+, "[a-z0-9-]+"' cmd/operator/main.go | sed -E 's/.*, "([a-z0-9-]+)"/\1/' | sort -u)
[ -n "$defined" ] || { echo "no flags found in cmd/operator/main.go" >&2; exit 1; }

rendered=$(helm template heimdall chart/heimdall \
  --set trivy.offline=true --set ecr.enabled=true --set leaderElection.enabled=true \
  --set falsePositives.inspectSecrets=true --set legacyCleanup.mode=dry-run --set slack.uiBaseUrl=https://ui.example \
  --set 'fallbackPullSecrets={a/b}' --set 'falsePositives.autoRules={r}' --set 'falsePositives.autoNamespaces={n}' \
  | grep -oE '^ +- "?--[a-z0-9-]+' | sed -E 's/^ +- "?--//' | sort -u)
[ -n "$rendered" ] || { echo "chart rendered no flags" >&2; exit 1; }

missing=$(comm -13 <(echo "$defined") <(echo "$rendered"))
if [ -n "$missing" ]; then
  echo "chart renders flags the operator does not define:" >&2
  echo "$missing" | sed 's/^/  --/' >&2
  exit 1
fi
echo "ok: $(echo "$rendered" | wc -l | tr -d ' ') chart flags all defined in cmd/operator/main.go"
