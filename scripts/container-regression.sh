#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
image_file=$(mktemp)
trap 'rm -f "$image_file"' EXIT
docker build --platform linux/amd64 --iidfile "$image_file" .
bash scripts/container-acceptance.sh "$(cat "$image_file")"
