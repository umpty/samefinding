import json
from collections.abc import Iterator
from dataclasses import dataclass, field

from samefinding.fields import as_str
from samefinding.match import Finding, Perhaps, Unit
from samefinding.model import FileReport, severity_rank
from samefinding.text import safe

VERSION = 1


@dataclass(slots=True)
class Outside:
    refs: list[str]
    host: str
    reason: str


@dataclass(slots=True)
class RunInfo:
    version: str
    table_version: int
    files: list[FileReport]
    scope_given: bool
    with_evidence: bool
    outside: list[Outside] = field(default_factory=list)
    unplaced: int = 0
    without_row: int = 0
    unmatched: list[tuple[str, str, int]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    remembered: int = 0


def dumps(obj: object) -> bytes:
    return (
        json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=False) + "\n"
    ).encode("ascii")


def place_info(finding: Finding) -> dict[str, object]:
    first = finding.units[0]
    place = first.claim.place
    paths = sorted({u.claim.place.path for u in finding.units if u.claim.place.path})
    row_place = finding.row.place if finding.row else "param"
    info: dict[str, object] = {
        "host": first.host,
        "port": place.port,
        "origin": place.origin_text()
        if first.host == place.host
        else (f"{first.host}:{place.port}" if place.port else first.host),
    }
    if row_place in ("url", "param"):
        info["path"] = first.claim.place.path
        info["query"] = list(place.query_names)
    else:
        info["paths"] = paths[:20]
        info["paths_total"] = len(paths)
    if first.shown_name:
        info["name"] = first.shown_name
    return info


def unit_info(unit: Unit, with_evidence: bool) -> dict[str, object]:
    claim = unit.claim
    data: dict[str, object] = {
        "ref": claim.ref,
        "tool": claim.tool,
        "id": claim.tool_id,
        "variant": claim.variant or None,
        "title": claim.title,
        "severity": claim.severity,
        "severity_raw": claim.severity_raw or None,
        "state": claim.state,
        "where": claim.where,
        "at": claim.place.text(),
        "fingerprint": unit.fingerprint,
    }
    if unit.shown_name:
        data["name"] = unit.shown_name
    if claim.cves:
        data["cves"] = list(claim.cves)
    if claim.systemic:
        data["systemic"] = True
    if unit.guessed:
        data["not_in_table"] = True
    if with_evidence and claim.evidence:
        data["evidence"] = claim.evidence
    return data


def finding_record(finding: Finding, with_evidence: bool) -> dict[str, object]:
    refs = sorted({u.claim.ref for u in finding.units}, key=_ref_key)
    return {
        "type": "finding",
        "id": finding.id,
        "title": finding.row.name if finding.row else _best_title(finding),
        "row": finding.row.id if finding.row else None,
        "kind": finding.kind,
        "place": place_info(finding),
        "severity": finding.severity,
        "severity_by_tool": finding.severity_by_tool,
        "severity_differs": finding.severity_differs,
        "severity_unknown_from": finding.severity_unknown_from,
        "same_because": finding.reasons,
        "refs": refs,
        "results": [
            unit_info(u, with_evidence)
            for u in sorted(finding.units, key=lambda u: _ref_key(u.claim.ref))
        ],
    }


def _best_title(finding: Finding) -> str:
    best = max(finding.units, key=lambda u: (_rank(u), -u.index))
    return best.claim.title


def _rank(unit: Unit) -> int:
    return severity_rank(unit.claim.severity)


def _ref_key(ref: str) -> tuple[int, int, str]:
    head, _, tail = ref.partition(":")
    return (int(head) if head.isdigit() else 0, int(tail) if tail.isdigit() else 0, tail)


def run_record(info: RunInfo, findings: int, perhaps: int) -> dict[str, object]:
    skipped = sum(len(f.skips) for f in info.files)
    return {
        "type": "run",
        "format": VERSION,
        "samefinding": info.version,
        "table_version": info.table_version,
        "files": [
            {
                "number": f.number,
                "path": f.path,
                "tool": f.tool,
                "bytes": f.size,
                "sha256": f.sha256,
                "results": f.results,
                "skipped": len(f.skips),
                "complete": f.complete,
            }
            for f in info.files
        ],
        "results": sum(f.results for f in info.files),
        "findings": findings,
        "perhaps": perhaps,
        "skipped": skipped,
        "outside_scope": sum(len(o.refs) for o in info.outside),
        "no_place": info.unplaced,
        "without_table_row": info.without_row,
        "without_table_row_by_id": [{"tool": t, "id": i, "count": c} for t, i, c in info.unmatched],
        "scope_given": info.scope_given,
        "evidence_kept": info.with_evidence,
        "splits_remembered": info.remembered,
        "notes": info.notes,
    }


def jsonl(info: RunInfo, findings: list[Finding], perhaps: list[Perhaps]) -> Iterator[bytes]:
    yield dumps(run_record(info, len(findings), len(perhaps)))
    for finding in findings:
        yield dumps(finding_record(finding, info.with_evidence))
    for item in perhaps:
        yield dumps({"type": "perhaps", "a": item.a, "b": item.b, "reason": item.reason})
    for out in info.outside:
        yield dumps(
            {"type": "outside_scope", "refs": out.refs, "host": out.host, "reason": out.reason}
        )
    for report in info.files:
        for skip in report.skips:
            yield dumps(
                {
                    "type": "skipped",
                    "ref": skip.ref,
                    "reason": skip.reason,
                    "counts_as_incomplete": skip.fatal,
                }
            )


def perhaps_text(perhaps: list[Perhaps], titles: dict[str, str]) -> Iterator[bytes]:
    for item in perhaps:
        first = safe(titles.get(item.a, ""), 80)
        second = safe(titles.get(item.b, ""), 80)
        text = f"{item.a} {first}\n{item.b} {second}\n    {safe(item.reason, 400)}\n\n"
        yield text.encode("ascii")


_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _location(finding: Finding) -> tuple[str, str | None]:
    place = place_info(finding)
    origin = str(place.get("origin"))
    path = place.get("path")
    name = as_str(place.get("name")) or None
    return (origin + path if isinstance(path, str) else origin), name


def _notifications(info: RunInfo, perhaps: list[Perhaps]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for report in info.files:
        for skip in report.skips:
            level = "error" if skip.fatal else "note"
            text = f"{safe(report.path)} result {skip.ref}: {safe(skip.reason, 300)}"
            out.append({"level": level, "message": {"text": text}})
    out.extend({"level": "note", "message": {"text": safe(n, 300)}} for n in info.notes)
    for outside in info.outside:
        text = f"{len(outside.refs)} results for {safe(outside.host)} are outside the scope"
        out.append({"level": "note", "message": {"text": text}})
    if perhaps:
        out.append(
            {"level": "note", "message": {"text": f"{len(perhaps)} pairs may be the same finding"}}
        )
    return out


def sarif(info: RunInfo, findings: list[Finding], perhaps: list[Perhaps]) -> Iterator[bytes]:
    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for finding in findings:
        rule_id = (
            finding.row.id
            if finding.row
            else f"{finding.units[0].claim.tool}:{finding.units[0].claim.tool_id}"
        )
        title = finding.row.name if finding.row else _best_title(finding)
        rules.setdefault(
            rule_id, {"id": rule_id, "name": title[:100], "shortDescription": {"text": title[:200]}}
        )
        uri, name = _location(finding)
        text = title + (f" at {uri}" if uri else "") + (f", parameter {name}" if name else "")
        if finding.reasons:
            text += " (" + "; ".join(finding.reasons) + ")"
        location: dict[str, object] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        if name:
            location["logicalLocations"] = [{"name": name, "kind": "parameter"}]
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL.get(finding.severity, "note"),
                "message": {"text": text},
                "locations": [location],
                "partialFingerprints": {"samefinding/v1": finding.id},
                "properties": {
                    "severity": finding.severity,
                    "severity_by_tool": finding.severity_by_tool,
                    "refs": sorted({u.claim.ref for u in finding.units}, key=_ref_key),
                    "same_because": finding.reasons,
                },
            }
        )
    complete = all(f.complete for f in info.files)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "samefinding",
                        "version": info.version,
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": complete,
                        "toolExecutionNotifications": _notifications(info, perhaps),
                    }
                ],
                "results": results,
                "properties": {
                    "outside_scope": [
                        {"host": o.host, "refs": o.refs, "reason": o.reason} for o in info.outside
                    ],
                    "perhaps": [{"a": p.a, "b": p.b, "reason": p.reason} for p in perhaps],
                    "skipped": [
                        {"ref": s.ref, "reason": s.reason} for f in info.files for s in f.skips
                    ],
                },
            }
        ],
    }
    yield dumps(document)
