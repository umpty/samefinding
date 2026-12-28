"""Measure start time, run time and memory on generated files.

usage: python bench/budgets.py [RESULTS]
"""

import json
import resource
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT = Path(sys.executable).with_name("samefinding")
DEFAULT_RESULTS = 100_000
START_RUNS = 50
HEADERS = (
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
    "referrer-policy",
)


def nuclei_lines(count: int) -> str:
    lines = []
    for i in range(count):
        host = f"h{i % 500}.example.test"
        lines.append(
            json.dumps(
                {
                    "template-id": "http-missing-security-headers",
                    "matcher-name": HEADERS[i % len(HEADERS)],
                    "info": {"name": "Missing headers", "severity": "info"},
                    "host": host,
                    "matched-at": f"https://{host}/p{i}",
                }
            )
        )
    return "\n".join(lines) + "\n"


def zap_xml(count: int) -> str:
    out = ['<?xml version="1.0"?><OWASPZAPReport><site name="https://h0.example.test"><alerts>']
    per_alert = 500
    for a in range(count // per_alert):
        out.append(f"<alertitem><pluginid>{10000 + a % 40}</pluginid><alert>a{a}</alert>")
        out.append("<riskcode>1</riskcode><instances>")
        for i in range(per_alert):
            n = a * per_alert + i
            uri = f"https://h{n % 500}.example.test/p{n}"
            out.append(f"<instance><uri>{uri}</uri><method>GET</method></instance>")
        out.append("</instances></alertitem>")
    out.append("</alerts></site></OWASPZAPReport>")
    return "".join(out)


def main() -> int:
    total = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_RESULTS
    starts = []
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    for _ in range(START_RUNS):
        began = time.perf_counter()
        subprocess.run([SCRIPT, "--version"], check=True, capture_output=True)
        starts.append(time.perf_counter() - began)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime) / START_RUNS
    starts.sort()
    median = statistics.median(starts) * 1000
    print(
        f"start: median {median:.0f} ms wall, worst of {START_RUNS} {starts[-1] * 1000:.0f} ms, "
        f"{cpu * 1000:.0f} ms cpu on average"
    )
    with tempfile.TemporaryDirectory() as tmp:
        nuclei = Path(tmp) / "n.jsonl"
        zap = Path(tmp) / "z.xml"
        nuclei.write_text(nuclei_lines(total // 2))
        zap.write_text(zap_xml(total // 2))
        out = Path(tmp) / "out.jsonl"
        began = time.perf_counter()
        run = subprocess.run(
            [SCRIPT, "merge", nuclei, zap, "-o", out, "--no-memory", "--quiet"],
            check=False,
            capture_output=True,
        )
        elapsed = time.perf_counter() - began
        peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
        memory = peak / divisor
        print(f"merge of {total} results: {elapsed:.1f} s, peak memory {memory:.0f} MB")
        size_in = (nuclei.stat().st_size + zap.stat().st_size) / 1e6
        print(f"input {size_in:.0f} MB, output {out.stat().st_size / 1e6:.0f} MB")
    return run.returncode


if __name__ == "__main__":
    raise SystemExit(main())
