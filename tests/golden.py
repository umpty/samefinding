"""The real scans of the practice applications, as files, with the result that is expected.

Run `python -m tests.golden` to write the expected result again after a change that is meant.
"""

import json
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

from tests.support import merge

from samefinding.pipeline import Result

ARCHIVES = Path(__file__).parent.parent / "bench" / "data"
EXPECTED = Path(__file__).parent / "data" / "golden.json"


def summary(result: Result) -> dict[str, object]:
    findings = result.outcome.findings
    joined = sorted(
        f"{f.row.id if f.row else f.kind} {'+'.join(sorted({u.claim.tool for u in f.units}))} "
        f"x{len({u.claim.ref for u in f.units})}"
        for f in findings
        if len({u.claim.tool for u in f.units}) > 1
    )
    reasons = Counter(p.reason.split(" (")[0][:70] for p in result.outcome.perhaps)
    return {
        "results": sum(f.results for f in result.info.files),
        "skipped": sum(len(f.skips) for f in result.info.files),
        "findings": len(findings),
        "joined_across_tools": joined,
        "perhaps": len(result.outcome.perhaps),
        "perhaps_reasons": dict(sorted(reasons.items())),
        "without_row": result.info.without_row,
    }


def run_archive(archive: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp, tarfile.open(archive) as tar:
        tar.extractall(tmp, filter="data")
        files = sorted(p for p in Path(tmp).iterdir() if p.suffix in (".xml", ".jsonl", ".json"))
        files = [f for f in files if f.name != "scanfuse-report.json"]
        return summary(merge(*files))


def archives() -> list[Path]:
    return sorted(ARCHIVES.glob("*.tar.gz"))


def main() -> int:
    data = {a.name.removesuffix(".tar.gz"): run_archive(a) for a in archives()}
    EXPECTED.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    sys.stdout.write(f"written {EXPECTED}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
