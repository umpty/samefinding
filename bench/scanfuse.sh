#!/usr/bin/env bash
# Makes the report of scanfuse 1.5.0 that bench/compare.py reads.
# usage: bench/scanfuse.sh REPORT_JSON FILE...
set -euo pipefail

report=${1:?report json}
shift
box=samefinding-scanfuse
trap 'docker rm -f "$box" > /dev/null 2>&1 || true' EXIT
docker rm -f "$box" > /dev/null 2>&1 || true
docker run -d --name "$box" --cpus 1 --memory 768m --pids-limit 200 python:3.13-slim sleep 600 > /dev/null
docker exec "$box" mkdir -p /w
names=()
for file in "$@"; do
  docker cp "$file" "$box:/w/$(basename "$file")"
  names+=("$(basename "$file")")
done
docker exec "$box" pip install -q scanfuse==1.5.0 > /dev/null 2>&1
docker exec -w /w "$box" scanfuse "${names[@]}" -o rep --format-out json > /dev/null
docker cp "$box:/w/rep/report.json" "$report"
