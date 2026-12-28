#!/usr/bin/env bash
# Makes the scan files in tests/data: real scanners against a small application of our own.
# usage: lab/run.sh OUTPUT_DIR   (Docker, internet for the images and the nuclei templates)
set -euo pipefail

out=${1:?usage: lab/run.sh OUTPUT_DIR}
here=$(cd "$(dirname "$0")" && pwd)
net=samefinding-lab
app=samefinding-lab-app
mkdir -p "$out"

cleanup() {
  docker rm -f "$app" samefinding-lab-nuclei samefinding-lab-zap > /dev/null 2>&1 || true
  docker network rm "$net" > /dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
docker network create "$net" > /dev/null

docker create --name "$app" --network "$net" --network-alias shop.test \
  --cpus 1 --memory 256m --pids-limit 100 \
  -e LAB_CERT=/tmp/c.pem -e LAB_KEY=/tmp/k.pem python:3.13-slim \
  sh -c 'python -c "import subprocess; subprocess.run([\"openssl\",\"req\",\"-x509\",\"-newkey\",\"rsa:2048\",\"-nodes\",\"-keyout\",\"/tmp/k.pem\",\"-out\",\"/tmp/c.pem\",\"-days\",\"2\",\"-subj\",\"/CN=shop.test\"],check=True,capture_output=True)" && exec python /app.py' > /dev/null
docker cp "$here/flawapp.py" "$app:/app.py"
docker start "$app" > /dev/null
for _ in $(seq 1 30); do
  docker run --rm --network "$net" curlimages/curl -sk -o /dev/null https://shop.test:8443/ && break
  sleep 1
done

docker run --rm --network "$net" --cpus 1 --memory 512m --pids-limit 100 instrumentisto/nmap \
  -sV -p 8443 --script "default,vuln,http-cookie-flags,http-headers,ssl-cert" -oX - shop.test > "$out/nmap.xml"

# The templates come from the tarball: the GitHub API refuses anonymous clients after a few calls.
docker run --name samefinding-lab-nuclei --network "$net" --cpus 2 --memory 1g --pids-limit 300 \
  --entrypoint sh projectdiscovery/nuclei:latest -c '
    mkdir -p /tmp/nt && cd /tmp/nt
    wget -q -O t.tgz https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main
    tar xzf t.tgz --strip-components=1 && rm t.tgz
    nuclei -ud /tmp/nt -duc -u https://shop.test:8443 -ni -silent -rl 200 -c 25 \
      -t /tmp/nt/http -tags cookie,cors,redirect,xss,sqli,exposure,misconfig,generic,listing,header,tech,debug,php \
      -jsonl -o /tmp/nuclei.jsonl -je /tmp/nuclei-array.json
    printf "https://shop.test:8443/search?q=a\nhttps://shop.test:8443/item?id=1\nhttps://shop.test:8443/go?url=/\n" > /tmp/urls.txt
    nuclei -ud /tmp/nt -duc -l /tmp/urls.txt -dast -ni -silent -rl 100 -c 10 \
      -t /tmp/nt/dast/vulnerabilities -jsonl -o /tmp/nuclei-dast.jsonl
  ' > /dev/null
for file in nuclei.jsonl nuclei-array.json nuclei-dast.jsonl; do
  docker cp "samefinding-lab-nuclei:/tmp/$file" "$out/$file"
done

docker run --name samefinding-lab-zap --network "$net" --cpus 3 --memory 1500m --pids-limit 400 \
  ghcr.io/zaproxy/zaproxy:stable sh -c '
    mkdir -p /zap/wrk
    zap-full-scan.py -t https://shop.test:8443/ -m 2 -T 8 -I -J zap.json -x zap.xml || true
    cp /zap/wrk/zap.json /zap/wrk/zap.xml /tmp/
  ' > /dev/null
docker cp samefinding-lab-zap:/tmp/zap.json "$out/zap.json"
docker cp samefinding-lab-zap:/tmp/zap.xml "$out/zap.xml"
ls -l "$out"
