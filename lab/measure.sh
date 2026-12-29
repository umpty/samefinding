#!/usr/bin/env bash
# Scans a practice application with the real scanners and keeps the result files.
# usage: lab/measure.sh NAME IMAGE PORT PATH OUTPUT_DIR
# example: lab/measure.sh bodgeit psiinon/bodgeit 8080 /bodgeit/ out/bodgeit
# Docker, internet for the scanner images and the nuclei templates. Never aim it at anything
# but a practice application that this script starts itself.
set -euo pipefail

name=${1:?name} image=${2:?image} port=${3:?port} path=${4:?path} out=${5:?output dir}
net=samefinding-measure
app=samefinding-measure-app
mkdir -p "$out"

cleanup() {
  docker rm -f "$app" > /dev/null 2>&1 || true
  docker network rm "$net" > /dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
docker network create "$net" > /dev/null
docker run -d --name "$app" --network "$net" --network-alias "$name.test" \
  --cpus 1 --memory 512m --pids-limit 400 "$image" > /dev/null
target="http://$name.test:$port$path"
for _ in $(seq 1 90); do
  docker run --rm --network "$net" curlimages/curl -s -o /dev/null "$target" && break
  sleep 2
done

docker run --rm --network "$net" --cpus 1 --memory 512m --pids-limit 100 instrumentisto/nmap \
  -sV -p "$port" --script "default,vuln,http-cookie-flags,http-headers" -oX - "$name.test" > "$out/nmap.xml"

# The disk of Docker can be full: scratch space is memory (tmpfs) and the results come back on
# standard output.
nuclei_run() {
  docker run --rm -i --network "$net" --cpus 1 --memory 1200m --pids-limit 300 \
    --tmpfs /tmp:size=500m --entrypoint sh projectdiscovery/nuclei:latest -c "
      cd /tmp && mkdir nt && cd nt
      wget -q -O t.tgz https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main
      tar xzf t.tgz --strip-components=1 && rm t.tgz
      cat > /tmp/urls.txt
      nuclei -ud /tmp/nt -duc -l /tmp/urls.txt -ni -silent -rl 100 -c 10 $1 -jsonl
    " 2> /dev/null || true
}
echo "$target" | nuclei_run "-t /tmp/nt/http -tags cookie,cors,redirect,xss,sqli,exposure,misconfig,generic,listing,header,tech,debug" > "$out/nuclei.jsonl"

docker run --rm --network "$net" --cpus 1 --memory 1400m --pids-limit 400 \
  --tmpfs /zap/wrk:size=200m,uid=1000 --tmpfs /home/zap/.ZAP:size=400m,uid=1000 \
  ghcr.io/zaproxy/zaproxy:stable sh -c "
    zap-full-scan.py -t $target -m 3 -T 12 -I -x zap.xml >&2 || true
    cat /zap/wrk/zap.xml
  " 2> /dev/null > "$out/zap.xml"

# The dast templates need addresses with parameters: the ones that the spider of ZAP found.
python3 - "$out/zap.xml" > "$out/urls.txt" << 'PY'
import re
import sys
import urllib.parse

seen = set()
for uri in re.findall(r"<uri>([^<]+)</uri>", open(sys.argv[1], encoding="utf-8").read()):
    uri = uri.replace("&amp;", "&")
    parts = urllib.parse.urlsplit(uri)
    key = (parts.path, tuple(sorted(urllib.parse.parse_qs(parts.query))))
    if parts.query and key not in seen and len(seen) < 60:
        seen.add(key)
        print(uri)
PY
nuclei_run "-dast -t /tmp/nt/dast/vulnerabilities" < "$out/urls.txt" > "$out/nuclei-dast.jsonl"
rm "$out/urls.txt"
ls -l "$out"
