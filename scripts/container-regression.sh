#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
build_args=()
expected=${VEYDRIS_EXPECTED_REVISION:-}
if [[ -n $expected ]]; then
  if [[ ! $expected =~ ^[a-f0-9]{40}$ ]]; then
    echo 'VEYDRIS_EXPECTED_REVISION must be a full lowercase Git commit SHA.' >&2
    exit 2
  fi
  build_args=(--build-arg "VEYDRIS_BUILD_REVISION=$expected")
fi
image_file=$(mktemp)
trap 'rm -f "$image_file"' EXIT
docker build --platform linux/amd64 --iidfile "$image_file" "${build_args[@]}" .
bash scripts/container-acceptance.sh "$(cat "$image_file")"
