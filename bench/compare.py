"""Count the weaknesses that two tools saw, and how samefinding and scanfuse put them together.

usage: python bench/compare.py ARCHIVE...
       python bench/compare.py --files SCANFUSE_REPORT FILE...

An ARCHIVE is a .tar.gz of the scan files of one application with the scanfuse report as
scanfuse-report.json (made by bench/scanfuse.sh).

The labels come from the words of the titles and the names of the templates, and from the page and
the parameter: not from the ids of the table, so a wrong variant in the table can show.
"""

import json
import re
import sys
import tarfile
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from samefinding.fields import as_dict, as_list, as_str
from samefinding.limits import Limits
from samefinding.match import Unit
from samefinding.pipeline import Request, run
from samefinding.table import load_default

TWO_TOOLS = 2
PARAMETER_KINDS = {
    "sqli",
    "xss-reflected",
    "xss-stored",
    "xss-dom",
    "redirect",
    "command-injection",
    "path-traversal",
    "crlf",
    "xxe",
    "ssti",
}
PAGE_KINDS = {"directory-listing", "env-file"}
HEADERS = {
    "strict-transport-security": "header-hsts",
    "x-frame-options": "header-clickjacking",
    "anti-clickjacking": "header-clickjacking",
    "x-content-type-options": "header-nosniff",
    "content-security-policy": "header-csp",
    "csp": "header-csp",
    "permissions-policy": "header-permissions",
    "permissions policy": "header-permissions",
}
NOT_MISSING = re.compile(
    r"multiple|malformed|disabled|report-only|obsolete|meta|wildcard|failure|invalid"
)
RULES = [
    ("cookie-httponly", re.compile(r"httponly")),
    ("cookie-samesite", re.compile(r"samesite")),
    ("cookie-secure", re.compile(r"cookie.*secure|secure.*cookie|cookies-without-secure")),
    ("sqli", re.compile(r"sql injection|sqli|sql-injection")),
    ("xss-reflected", re.compile(r"reflected")),
    ("xss-stored", re.compile(r"persistent|stored")),
    ("xss-dom", re.compile(r"dom based|dom-xss")),
    ("redirect", re.compile(r"open redirect|external redirect|open-redirect")),
    ("command-injection", re.compile(r"command injection|command-injection")),
    ("path-traversal", re.compile(r"path traversal|lfi|local file")),
    ("crlf", re.compile(r"crlf")),
    ("xxe", re.compile(r"xml external|xxe")),
    ("ssti", re.compile(r"template injection|ssti")),
    ("directory-listing", re.compile(r"directory listing|directory browsing|dir-listing")),
    ("env-file", re.compile(r"\.env|-env\b")),
]


@dataclass(frozen=True, slots=True)
class Item:
    ref: str
    tool: str
    tool_id: str
    title: str
    key: tuple[str, str, str] | None
    finding: str
    identifiers: str


def kind_of(text: str) -> str | None:
    lowered = text.lower()
    for header, kind in HEADERS.items():
        if header in lowered and ("missing" in lowered or "not set" in lowered):
            return None if NOT_MISSING.search(lowered) else kind
    for kind, pattern in RULES:
        if pattern.search(lowered):
            return kind
    return None


def key_of(unit: Unit) -> tuple[str, str, str] | None:
    claim = unit.claim
    kind = kind_of(f"{claim.tool_id} {claim.variant} {claim.title}")
    if kind is None:
        return None
    if kind in PARAMETER_KINDS:
        return (kind, claim.place.path or "", unit.shown_name or "")
    if kind.startswith("cookie"):
        return (kind, "", unit.shown_name or "")
    if kind in PAGE_KINDS:
        return (kind, claim.place.path or "", "")
    return (kind, "", "")


def scanfuse_key(item_tool: str, tool_id: str, title: str) -> str:
    cut = title.rsplit(" (", 1)[0] if item_tool == "nuclei" and title.endswith(")") else title
    prefix = {"nuclei": "nuclei-template", "zap": "zap-plugin"}.get(item_tool, item_tool)
    return f"{prefix}:{tool_id}|{cut.strip().lower()}"


def scanfuse_map(report: Path) -> dict[str, int]:
    findings = as_list(as_dict(json.loads(report.read_text())).get("findings"))
    mapping: dict[str, int] = {}
    for index, raw in enumerate(findings):
        finding = as_dict(raw)
        title = as_str(finding.get("title")).strip().lower()
        for identifier in as_list(finding.get("identifiers")):
            mapping.setdefault(f"{as_str(identifier)}|{title}", index)
    return mapping


def items_of(files: list[Path]) -> tuple[list[Item], int]:
    request = Request(
        [("", str(f)) for f in files], Limits(), load_default(), set(), None, False, "bench"
    )
    result = run(request)
    items = []
    for finding in result.outcome.findings:
        for unit in finding.units:
            claim = unit.claim
            ident = f"{claim.tool} {claim.tool_id}" + (f" {claim.variant}" if claim.variant else "")
            items.append(
                Item(
                    claim.ref,
                    claim.tool,
                    claim.tool_id,
                    claim.title,
                    key_of(unit),
                    finding.id,
                    ident,
                )
            )
    return items, sum(f.results for f in result.info.files)


def measure(files: list[Path], report: Path) -> dict[str, object]:
    items, results = items_of(files)
    mapping = scanfuse_map(report)
    theirs = {i: mapping.get(scanfuse_key(i.tool, i.tool_id, i.title)) for i in items}
    by_key: dict[tuple[str, str, str], list[Item]] = defaultdict(list)
    for item in items:
        if item.key is not None:
            by_key[item.key].append(item)
    kinds: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for key, group in by_key.items():
        if len({i.tool for i in group}) < TWO_TOOLS:
            continue
        row = kinds[key[0]]
        row[0] += 1
        row[1] += len({i.finding for i in group}) == 1
        row[2] += len({theirs[i] for i in group}) == 1 and theirs[group[0]] is not None
    ours, ours_several = _mixed({i: i.finding for i in items})
    others, others_several = _mixed({i: str(theirs[i]) for i in items if theirs[i] is not None})
    return {
        "results": results,
        "unlabelled": sum(1 for i in items if i.key is None),
        "kinds": dict(sorted(kinds.items())),
        "mixed_samefinding": ours,
        "mixed_scanfuse": others,
        "several_samefinding": ours_several,
        "several_scanfuse": others_several,
    }


def _mixed(groups: dict[Item, str]) -> tuple[list[str], int]:
    kinds: dict[str, set[str]] = defaultdict(set)
    keys: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
    names: dict[str, set[str]] = defaultdict(set)
    for item, group in groups.items():
        if item.key is not None:
            kinds[group].add(item.key[0])
            keys[group].add(item.key)
            names[group].add(item.identifiers)
    different = sorted(
        f"{len(kinds[g])} kinds of weakness in one finding: {', '.join(sorted(names[g]))}"
        for g in kinds
        if len(kinds[g]) > 1
    )
    several = sum(1 for g in keys if len(kinds[g]) == 1 and len(keys[g]) > 1)
    return different, several


def show(name: str, figures: dict[str, object]) -> None:
    print(f"{name}: {figures['results']} results, {figures['unlabelled']} without a label")
    head = ("kind", "seen by two tools", "samefinding joined all", "scanfuse joined all")
    print(f"  {head[0]:<20}{head[1]:>18}{head[2]:>24}{head[3]:>21}")
    kinds = as_dict(figures["kinds"])
    totals = [0, 0, 0]
    for kind, row in kinds.items():
        print(f"  {kind:<20}{row[0]:>18}{row[1]:>24}{row[2]:>21}")
        totals = [a + b for a, b in zip(totals, row, strict=True)]
    print(f"  {'all':<20}{totals[0]:>18}{totals[1]:>24}{totals[2]:>21}")
    for tool in ("samefinding", "scanfuse"):
        mixed = as_list(figures[f"mixed_{tool}"])
        several = figures[f"several_{tool}"]
        print(
            f"  {tool}: findings that hold different kinds of weakness: {len(mixed)}; "
            f"findings that list several places or names of one kind: {several}"
        )
        for line in mixed[:8]:
            print(f"    {line}")


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--files":
        show("files", measure([Path(a) for a in args[2:]], Path(args[1])))
        return 0
    for archive in args:
        with tempfile.TemporaryDirectory() as tmp, tarfile.open(archive) as tar:
            tar.extractall(tmp, filter="data")
            folder = Path(tmp)
            files = sorted(p for p in folder.iterdir() if p.name != "scanfuse-report.json")
            show(Path(archive).name, measure(files, folder / "scanfuse-report.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
