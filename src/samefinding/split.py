import hashlib
import json
from collections.abc import Iterator
from itertools import combinations
from pathlib import Path

from samefinding.fields import as_dict, as_list, as_str
from samefinding.fileio import InputError
from samefinding.limits import Limits
from samefinding.model import SEVERITIES, UNKNOWN, severity_rank
from samefinding.output import dumps

MAX_PAIRS = 200_000
MIN_GROUPS = 2


class SplitError(Exception):
    pass


def read_records(path: Path, limits: Limits) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    total = 0
    try:
        with path.open("rb") as handle:
            for number, line in enumerate(handle, 1):
                total += len(line)
                if total > limits.max_file_bytes or len(line) > limits.max_record_bytes * 4:
                    raise SplitError(f"{path} is too large to read")
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                except (ValueError, RecursionError) as error:
                    raise SplitError(f"{path} line {number} is not valid JSON") from error
                if not isinstance(data, dict):
                    raise SplitError(f"{path} line {number} is not a JSON object")
                records.append(as_dict(data))
    except OSError as error:
        raise InputError(f"cannot read {path}: {error.strerror}") from error
    if not records or records[0].get("type") != "run":
        raise SplitError(f"{path} is not an output file of samefinding merge")
    return records


def _group_key(result: dict[str, object]) -> str:
    return "\x1f".join(as_str(result.get(k)) for k in ("tool", "id", "variant"))


def split_record(finding: dict[str, object]) -> tuple[list[dict[str, object]], set[frozenset[str]]]:
    results = [as_dict(r) for r in as_list(finding.get("results"))]
    groups: dict[str, list[dict[str, object]]] = {}
    for result in results:
        groups.setdefault(_group_key(result), []).append(result)
    if len(groups) < MIN_GROUPS:
        raise SplitError("the finding holds results of one kind only, there is nothing to split")
    prints = {
        key: sorted({as_str(r.get("fingerprint")) for r in rows if r.get("fingerprint")})
        for key, rows in groups.items()
    }
    count = sum(len(a) * len(b) for a, b in combinations(prints.values(), 2))
    if count > MAX_PAIRS:
        raise SplitError("the finding is too large to split and remember")
    pairs = {frozenset((x, y)) for a, b in combinations(prints.values(), 2) for x in a for y in b}
    parts: list[dict[str, object]] = []
    for key, rows in groups.items():
        part = dict(finding)
        digest = hashlib.sha256((as_str(finding.get("id")) + key).encode()).hexdigest()
        part["id"] = f"F-{digest[:8]}"
        part["kind"] = "split"
        part["row"] = None
        part["same_because"] = [f"split from {as_str(finding.get('id'))} by hand"]
        part["results"] = rows
        part["refs"] = sorted({as_str(r.get("ref")) for r in rows})
        known = [as_str(r.get("severity")) for r in rows if as_str(r.get("severity")) in SEVERITIES]
        top = max(known, key=severity_rank) if known else UNKNOWN
        part["severity"] = top
        part["severity_by_tool"] = {as_str(rows[0].get("tool")): top}
        part["severity_differs"] = False
        part["severity_unknown_from"] = []
        parts.append(part)
    return parts, pairs


def rewrite(
    records: list[dict[str, object]], finding_id: str
) -> tuple[Iterator[bytes], set[frozenset[str]]]:
    index = next(
        (
            i
            for i, r in enumerate(records)
            if r.get("type") == "finding" and r.get("id") == finding_id
        ),
        None,
    )
    if index is None:
        raise SplitError(f"there is no finding {finding_id} in this file")
    parts, pairs = split_record(records[index])
    new_ids = [as_str(p["id"]) for p in parts]
    out: list[dict[str, object]] = []
    for i, record in enumerate(records):
        if i == index:
            out.extend(parts)
        elif record.get("type") == "perhaps" and finding_id in (record.get("a"), record.get("b")):
            for new in new_ids:
                copy = dict(record)
                copy["a" if record.get("a") == finding_id else "b"] = new
                out.append(copy)
        else:
            out.append(record)
    run = dict(out[0])
    run["findings"] = sum(1 for r in out if r.get("type") == "finding")
    run["perhaps"] = sum(1 for r in out if r.get("type") == "perhaps")
    notes = [as_str(n) for n in as_list(run.get("notes"))]
    run["notes"] = [*notes, f"{finding_id} was split by hand"]
    out[0] = run
    return (dumps(r) for r in out), pairs
