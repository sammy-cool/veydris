#!/usr/bin/env bash
set -euo pipefail

image_id=${1:-}
if [[ ! $image_id =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo 'Pass the locally built image ID (sha256:...). No registry pull is allowed.' >&2
  exit 2
fi
expected=${VEYDRIS_EXPECTED_REVISION:-}
if [[ -n $expected && ! $expected =~ ^[a-f0-9]{40}$ ]]; then
  echo 'VEYDRIS_EXPECTED_REVISION must be a full lowercase Git commit SHA.' >&2
  exit 2
fi
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
container=''
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n $container ]]; then
    if [[ $status != 0 ]]; then docker logs --tail 100 "$container" >&2 || true; fi
    docker rm -f "$container" >/dev/null || status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# No host mounts, published ports or inherited deployment credentials.
# The writable container layer is disposable and retained only for the restart check.
SESSION_SECRET=$(openssl rand -hex 32)
ENCRYPTION_KEY=$(openssl rand -hex 32)
export SESSION_SECRET ENCRYPTION_KEY
container=$(docker create --pull=never --network none --cap-drop ALL \
  --security-opt no-new-privileges --memory 1g --pids-limit 256 \
  --env SESSION_SECRET --env ENCRYPTION_KEY --env STRICT_ENV_CHECK=true \
  --env DATABASE_URL=file:/app/data/acceptance.db --env TURSO_DATABASE_URL= \
  --env TURSO_AUTH_TOKEN= --env TURSO_TOKEN= --env VEYDRIS_REQUIRE_REMOTE_DB=false \
  --env VEYDRIS_OWNERSHIP_DNS_HOSTS= --env VEYDRIS_GITHUB_PR_SCOPES= \
  --env NEXT_PUBLIC_SENTINEL_ENABLED=false --env APP_URL= --env NEXT_PUBLIC_APP_URL= \
  --env RENDER_EXTERNAL_URL= --env ALLOW_PUBLIC_REGISTRATION=false "$image_id")
docker cp "$script_dir/container-smoke.mjs" "$container:/tmp/veydris-container-smoke.mjs"
docker start "$container" >/dev/null
docker exec --env "VEYDRIS_EXPECTED_REVISION=$expected" "$container" node /tmp/veydris-container-smoke.mjs
docker restart -t 15 "$container" >/dev/null
docker exec --env "VEYDRIS_EXPECTED_REVISION=$expected" "$container" node /tmp/veydris-container-smoke.mjs
printf 'PASS: tested image %s booted and restarted successfully\n' "$image_id"
