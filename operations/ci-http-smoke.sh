#!/usr/bin/env bash
set -euo pipefail
image=${1:?exact digest required}
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$image" == *@sha256:* ]]
name="resin-http-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --network none \
  -e RESIN_ADMIN_TOKEN=isolated-ci-admin-token -e RESIN_PROXY_TOKEN=isolated-ci-proxy-token \
  -e RESIN_LISTEN_ADDRESS=127.0.0.1 "$image" >/dev/null
for attempt in {1..60}; do
  if docker exec "$name" wget -qO- http://127.0.0.1:2260/healthz >/dev/null; then break; fi
  test "$(docker inspect --format '{{.State.Running}}' "$name")" = true
  sleep 1
done
docker exec "$name" wget -qO- http://127.0.0.1:2260/healthz >/dev/null
docker exec "$name" wget -qO- --header='Authorization: Bearer isolated-ci-admin-token' \
  http://127.0.0.1:2260/api/v1/system/info | jq -e --arg sha "$GITHUB_SHA" '.git_commit == $sha'
docker exec "$name" wget -qO- http://127.0.0.1:2260/ui/ > "$RUNNER_TEMP/resin-index.html"
test -s "$RUNNER_TEMP/resin-index.html"
echo 'HTTP startup, exact version and UI passed'
