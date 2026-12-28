"""Score samefinding and a scanfuse report against hand written truth labels.

usage: python bench/compare.py TRUTH SCANFUSE_REPORT FILE...
"""

import itertools
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from samefinding.fields import as_dict, as_list, as_str
from samefinding.limits import Limits
from samefinding.match import Outcome, Unit
from samefinding.pipeline import Request, run
from samefinding.table import load_default


@dataclass(frozen=True, slots=True)
class Item:
    ref: str
    tool: str
    tool_id: str
    title: str
    label: str | None
    finding: str


def label_of(rules: list[object], unit: Unit) -> str | None:
    claim = unit.claim
    wanted = {
        "tool": claim.tool,
        "id": claim.tool_id,
        "variant": claim.variant,
        "name": unit.name or "",
        "path": claim.place.path or "",
    }
    for raw in rules:
        rule = as_dict(raw)
        if all(rule.get(key, value) == value for key, value in wanted.items()):
            return as_str(rule["label"])
    return None


def items_of(outcome: Outcome, rules: list[object]) -> list[Item]:
    items = []
    for finding in outcome.findings:
        for unit in finding.units:
            claim = unit.claim
            label = label_of(rules, unit)
            items.append(Item(claim.ref, claim.tool, claim.tool_id, claim.title, label, finding.id))
    return items


def scanfuse_key(item: Item) -> str:
    title = (
        item.title.rsplit(" (", 1)[0]
        if item.tool == "nuclei" and item.title.endswith(")")
        else item.title
    )
    prefix = {"nuclei": "nuclei-template", "zap": "zap-plugin"}.get(item.tool, item.tool)
    return f"{prefix}:{item.tool_id}|{title.strip().lower()}"


def scanfuse_map(report: Path) -> dict[str, int]:
    findings = as_list(as_dict(json.loads(report.read_text())).get("findings"))
    mapping: dict[str, int] = {}
    for index, raw in enumerate(findings):
        finding = as_dict(raw)
        title = as_str(finding.get("title")).strip().lower()
        for identifier in as_list(finding.get("identifiers")):
            mapping.setdefault(f"{as_str(identifier)}|{title}", index)
    return mapping


def main() -> int:
    truth, report, *files = sys.argv[1:]
    rules = as_list(json.loads(Path(truth).read_text()))
    request = Request(
        [("", f) for f in files], Limits(), load_default(), set(), None, False, "bench"
    )
    result = run(request)
    items = items_of(result.outcome, rules)
    mapping = scanfuse_map(Path(report))
    mine = {i: i.finding for i in items}
    theirs = {i: mapping.get(scanfuse_key(i)) for i in items}
    perhaps = {tuple(sorted((p.a, p.b))) for p in result.outcome.perhaps}
    true_pairs = false_mine = false_theirs = found_mine = found_theirs = maybe_mine = 0
    for a, b in itertools.combinations(items, 2):
        if a.ref == b.ref or a.label is None or b.label is None:
            continue
        same_truth = a.label == b.label and a.tool != b.tool
        joined_mine = mine[a] == mine[b]
        joined_theirs = theirs[a] is not None and theirs[a] == theirs[b]
        if same_truth:
            true_pairs += 1
            found_mine += joined_mine
            found_theirs += joined_theirs
            maybe_mine += (not joined_mine) and tuple(sorted((mine[a], mine[b]))) in perhaps
        elif a.label != b.label:
            false_mine += joined_mine
            false_theirs += joined_theirs
    unmapped = sum(1 for i in items if theirs[i] is None)
    print(f"results read: {sum(f.results for f in result.info.files)}")
    ours, theirs_count = len(result.outcome.findings), len(set(mapping.values()))
    print(f"findings: samefinding {ours}, scanfuse {theirs_count}")
    print(f"true pairs of results from two tools: {true_pairs}")
    print(f"  joined by samefinding {found_mine}, listed as perhaps {maybe_mine}")
    print(f"  joined by scanfuse {found_theirs}")
    print(
        f"pairs of different weaknesses joined: samefinding {false_mine}, scanfuse {false_theirs}"
    )
    print(f"results that could not be matched to a scanfuse finding: {unmapped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
