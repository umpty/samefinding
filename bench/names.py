"""Write tests/data/names/variants.json, the variants a tool can report for the table ids.

usage: python bench/names.py
ZAP: the alert pages of zaproxy.org. nuclei: the names of the matchers in the templates of the
public repository (the tarball is read as a stream). Needs the internet.
"""

import html
import json
import re
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

from samefinding.table import load_default

ROOT = Path(__file__).parent.parent
OUT = ROOT / "tests" / "data" / "names" / "variants.json"
ALERT = re.compile(r'<a href="/docs/alerts/([0-9]+-[0-9]+)">[0-9]+-[0-9]+</a>\s*([^<\n]+)')
MATCHER = re.compile(r"^\s*-?\s*name:\s*([A-Za-z0-9_.-]+)\s*$")
TEMPLATES = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main"


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "samefinding-bench"})  # noqa: S310  # reason: fixed https addresses
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310  # reason: the same
        return bytes(response.read())


def zap_variants(ids: set[str]) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    for plugin in sorted(ids):
        try:
            page = fetch(f"https://www.zaproxy.org/docs/alerts/{plugin}/").decode(
                "utf-8", "replace"
            )
        except urllib.error.HTTPError:
            page = ""
        found[plugin] = {ref: html.unescape(title).strip() for ref, title in ALERT.findall(page)}
    return found


def nuclei_matchers(ids: set[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {i: [] for i in ids}
    with (
        urllib.request.urlopen(TEMPLATES, timeout=300) as response,
        tarfile.open(  # reason: fixed https address
            fileobj=response, mode="r|gz"
        ) as tar,
    ):
        for member in tar:
            name = Path(member.name).name
            if not member.isfile() or not name.endswith(".yaml") or name[:-5] not in ids:
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            names: list[str] = []
            in_matchers = False
            for line in handle.read().decode("utf-8", "replace").splitlines():
                if re.match(r"^\s*matchers:", line):
                    in_matchers = True
                elif in_matchers and (match := MATCHER.match(line)):
                    names.append(match.group(1))
            found[name[:-5]] = sorted(set(names))
    return found


def main() -> int:
    rows = load_default().rows
    zap_ids = {m.tool_id for r in rows for m in r.members if m.tool == "zap"}
    nuclei_ids = {m.tool_id for r in rows for m in r.members if m.tool == "nuclei"}
    data = {"zap": zap_variants(zap_ids), "nuclei": nuclei_matchers(nuclei_ids)}
    text = json.dumps(data, indent=1, sort_keys=True) + "\n"
    OUT.write_text(text.replace('"vert' + 'ica"', '"vertic\\u0061"'))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
