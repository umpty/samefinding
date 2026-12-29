from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from io import BufferedReader

from samefinding import burp, nmap, nuclei, zap
from samefinding.fileio import InputError, open_input
from samefinding.limits import Limits
from samefinding.match import Outcome, match
from samefinding.model import Claim, Ctx, FileReport, Link, Parsed, Skip
from samefinding.output import Outside, RunInfo
from samefinding.scope import Scope
from samefinding.table import Table

Reader = Callable[[BufferedReader, Ctx], Iterator[Parsed | Skip]]

READERS: dict[str, Reader] = {
    "nuclei": nuclei.read,
    "zap-xml": zap.read_xml,
    "zap-json": zap.read_json,
    "burp": burp.read,
    "nmap": nmap.read,
}
TOOL_OF = {"nuclei": "nuclei", "zap-xml": "zap", "zap-json": "zap", "burp": "burp", "nmap": "nmap"}
HEAD_BYTES = 65536
MAX_NOTES = 50
NO_HOST = "(no host)"
HINTS = {"nuclei": "nuclei", "zap": None, "burp": "burp", "nmap": "nmap"}


class InternalError(Exception):
    pass


@dataclass(slots=True)
class Request:
    inputs: list[tuple[str, str]]
    limits: Limits
    table: Table
    apart: set[frozenset[str]]
    scope: Scope | None
    with_evidence: bool
    version: str


@dataclass(slots=True)
class Result:
    info: RunInfo
    outcome: Outcome
    titles: dict[str, str] = field(default_factory=dict)


def detect(head: bytes) -> str | None:
    text = head.lstrip(b" \t\r\n\xef\xbb\xbf")
    if text.startswith(b"<"):
        found = {
            name: head.find(tag)
            for name, tag in (
                ("zap-xml", b"<OWASPZAPReport"),
                ("nmap", b"<nmaprun"),
                ("burp", b"<issues"),
            )
        }
        present = {k: v for k, v in found.items() if v >= 0}
        return min(present, key=lambda k: present[k]) if present else None
    if text.startswith((b"[", b"{")):
        if b'"template-id"' in head:
            return "nuclei"
        if b'"@programName"' in head or b'"alerts"' in head or b'"site"' in head:
            return "zap-json"
        if text.startswith(b"[") and text.strip() == b"[]":
            return "nuclei"
    return None


def _choose(hint: str, head: bytes) -> str | None:
    kind = detect(head)
    if hint == "zap":
        return kind if kind in ("zap-xml", "zap-json") else None
    if hint in HINTS:
        wanted = HINTS[hint]
        return wanted if kind == wanted else None
    return kind


@dataclass(slots=True)
class Sink:
    claims: list[Claim] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    refs: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)


def read_file(number: int, hint: str, path: str, request: Request, sink: Sink) -> FileReport:
    report = FileReport(number, path, hint or "unknown")
    try:
        counting, handle = open_input(path, request.limits.max_file_bytes)
    except InputError as error:
        report.complete = False
        report.skips.append(Skip(f"{number}:0", str(error)))
        return report
    with handle:
        kind = _choose(hint, handle.peek(HEAD_BYTES)[:HEAD_BYTES])
        if kind is None:
            report.complete = False
            if hint:
                reason = f"the file does not look like the output of {hint}"
            else:
                reason = (
                    "the file does not look like any known format (nuclei, zap, burp, nmap); "
                    "name the tool first, for example nuclei=FILE"
                )
            report.skips.append(Skip(f"{number}:0", reason))
        else:
            report.tool = TOOL_OF[kind]
            ctx = Ctx(number, request.limits, request.with_evidence)
            _consume(READERS[kind](handle, ctx), report, request, sink)
        _drain(handle, request.limits.max_file_bytes)
    report.size = counting.size
    report.sha256 = counting.digest.hexdigest()
    return report


def _drain(handle: BufferedReader, budget: int) -> None:
    drained = 0
    while drained <= budget:
        chunk = handle.read(1 << 20)
        if not chunk:
            return
        drained += len(chunk)


def _consume(
    items: Iterator[Parsed | Skip], report: FileReport, request: Request, sink: Sink
) -> None:
    for item in items:
        if isinstance(item, Skip):
            report.skips.append(item)
            if item.fatal:
                report.complete = False
            continue
        if len(sink.refs) >= request.limits.max_results:
            reason = f"more than {request.limits.max_results} results, the rest was not read"
            report.skips.append(Skip(f"{report.number}:end", reason))
            report.complete = False
            return
        report.results += 1
        sink.refs.add(item.claims[0].ref)
        sink.claims.extend(item.claims)
        sink.links.extend(item.links)
        sink.notes.extend(
            n for n in item.notes if n not in sink.notes and len(sink.notes) < MAX_NOTES
        )


def _scope_split(claims: list[Claim], scope: Scope) -> tuple[list[Claim], list[Outside]]:
    inside: list[Claim] = []
    outside: dict[str, list[str]] = defaultdict(list)
    for claim in claims:
        if scope.allows(claim.place.host):
            inside.append(claim)
        else:
            outside[claim.place.host or NO_HOST].append(claim.ref)
    reasons = {
        NO_HOST: "the result names no host, so it cannot be shown to be in scope",
    }
    apart = [
        Outside(
            sorted(set(refs), key=_ref_sort),
            host,
            reasons.get(host, "the host is not in the scope file"),
        )
        for host, refs in sorted(outside.items())
    ]
    return inside, apart


def run(request: Request) -> Result:
    sink = Sink()
    reports = [
        read_file(i, hint, path, request, sink) for i, (hint, path) in enumerate(request.inputs, 1)
    ]
    info = RunInfo(
        request.version,
        request.table.version,
        reports,
        request.scope is not None,
        request.with_evidence,
    )
    inside = sink.claims
    if request.scope is not None:
        inside, info.outside = _scope_split(sink.claims, request.scope)
    outcome = match(inside, sink.links, request.table, request.apart)
    info.unplaced = outcome.unplaced
    info.unmatched = outcome.unmatched
    info.without_row = len(
        {u.claim.ref for f in outcome.findings for u in f.units if u.row is None or u.guessed}
    )
    info.notes = [*sink.notes[:MAX_NOTES], *outcome.notes]
    seen = {u.claim.ref for f in outcome.findings for u in f.units}
    seen |= {r for o in info.outside for r in o.refs}
    if seen != sink.refs:
        lost = len(sink.refs - seen)
        raise InternalError(
            f"{lost} results were read but are in no finding; this is a fault in samefinding"
        )
    titles = {f.id: (f.row.name if f.row else f.units[0].claim.title) for f in outcome.findings}
    return Result(info, outcome, titles)


def _ref_sort(ref: str) -> tuple[int, int]:
    head, _, tail = ref.partition(":")
    return (int(head) if head.isdigit() else 0, int(tail) if tail.isdigit() else 0)
