import itertools
import json
from collections import defaultdict
from pathlib import Path

import pytest
from tests.support import DATA, merge

from samefinding.pipeline import Result

SETS = DATA / "sets"
ORDER = {
    "router": ("nuclei.jsonl", "dast.jsonl", "zap.json", "nmap.xml"),
    "login": ("nuclei.jsonl", "zap.json"),
}
# seen by two tools, joined, in doubt, double without a word, pairs of different weaknesses joined
EXPECTED = {"router": (7, 7, 0, 0, 0), "login": (7, 6, 1, 0, 0)}


def count(name: str, result: Result) -> tuple[int, int, int, int, int]:
    labels = json.loads((SETS / name / "labels.json").read_text())
    if name == "login":
        labels = {k.replace("3:", "2:", 1): v for k, v in labels.items()}
    finding_of: dict[str, str] = {}
    tools_of: dict[str, set[str]] = defaultdict(set)
    label_of: dict[str, str] = {}
    for finding in result.outcome.findings:
        for unit in finding.units:
            key = f"{unit.claim.ref}|{unit.claim.tool_id}"
            label = labels.get(key)
            if label is None:
                continue
            finding_of[key] = finding.id
            label_of[key] = label
            tools_of[label].add(unit.claim.tool)
    doubts = {(p.a, p.b) for p in result.outcome.perhaps} | {
        (p.b, p.a) for p in result.outcome.perhaps
    }
    seen = joined = doubt = double = 0
    for label, tools in tools_of.items():
        if len(tools) < 2:
            continue
        seen += 1
        findings = {finding_of[k] for k, v in label_of.items() if v == label}
        if len(findings) == 1:
            joined += 1
        elif any((a, b) in doubts for a, b in itertools.permutations(findings, 2)):
            doubt += 1
        else:
            double += 1
    by_finding: dict[str, set[str]] = defaultdict(set)
    for key, finding_id in finding_of.items():
        by_finding[finding_id].add(label_of[key])
    wrong = sum(1 for kinds in by_finding.values() if len(kinds) > 1)
    return seen, joined, doubt, double, wrong


@pytest.mark.parametrize("name", sorted(ORDER))
def test_the_reviewers_scans_give_the_counted_result(name: str) -> None:
    files: list[Path] = [SETS / name / f for f in ORDER[name]]
    assert count(name, merge(*files)) == EXPECTED[name]
