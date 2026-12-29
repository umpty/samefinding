import argparse
import errno
import importlib
import os
import signal
import sys
from pathlib import Path

from samefinding import memory
from samefinding.fileio import InputError, read_small, write_private
from samefinding.limits import MIB, Limits
from samefinding.match import Finding
from samefinding.output import jsonl, perhaps_text, sarif
from samefinding.pipeline import HINTS, InternalError, Request, Result, run
from samefinding.scope import Scope, ScopeError
from samefinding.split import SplitError, read_records, rewrite
from samefinding.table import TableError, load_default, load_with
from samefinding.text import safe

PROGRAM = "samefinding"
CLOSED_PIPE = errno.EINVAL if sys.platform == "win32" else errno.EPIPE
EXIT_EPILOG = (
    "exit codes: 0 done, 1 failed, 2 wrong usage, "
    "3 done but not everything could be read (named on stderr)"
)
MAX_PROBLEMS = 20
SHOWN = 25
SHOWN_UNMATCHED = 5


class _Version(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        del namespace, values, option_string
        sys.stdout.write(f"{_version()}\n")
        parser.exit()


def _version() -> str:
    return str(importlib.import_module("importlib.metadata").version(PROGRAM))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        allow_abbrev=False,
        epilog=EXIT_EPILOG + ". example: %(prog)s merge nuclei.jsonl zap.xml nmap.xml -o out.jsonl",
    )
    parser.add_argument("--version", action=_Version, nargs=0)
    sub = parser.add_subparsers(dest="command", required=True)
    merge = sub.add_parser(
        "merge",
        allow_abbrev=False,
        help="join the results of several scanner files",
        epilog=EXIT_EPILOG,
    )
    merge.add_argument(
        "files",
        nargs="+",
        metavar="FILE",
        help="a result file, or tool=FILE with tool one of "
        + ", ".join(HINTS)
        + "; - reads standard input",
    )
    merge.add_argument(
        "-o", "--output", required=True, metavar="OUT", help="where to write; - for standard output"
    )
    merge.add_argument("--format", choices=("jsonl", "sarif"), default="jsonl")
    merge.add_argument(
        "--scope",
        type=Path,
        metavar="FILE",
        help="hosts that were agreed, one per line; results outside are set apart",
    )
    merge.add_argument(
        "--table", type=Path, metavar="FILE", help="more rows for the table of weaknesses"
    )
    merge.add_argument(
        "--memory",
        type=Path,
        metavar="FILE",
        help="file of splits to honour (default: the state directory)",
    )
    merge.add_argument("--no-memory", action="store_true", help="ignore remembered splits")
    merge.add_argument(
        "--with-evidence",
        action="store_true",
        help="keep requests, responses and evidence in the output",
    )
    merge.add_argument("--replace", action="store_true", help="overwrite an existing output file")
    merge.add_argument(
        "--max-file-mib",
        type=int,
        default=256,
        metavar="N",
        help="largest input file in MiB (default 256)",
    )
    merge.add_argument("--quiet", action="store_true", help="print nothing but problems")
    split = sub.add_parser(
        "split", allow_abbrev=False, help="undo a merge and remember it", epilog=EXIT_EPILOG
    )
    split.add_argument("finding", metavar="ID", help="a finding id such as F-1a2b3c4d")
    split.add_argument("file", type=Path, metavar="OUT", help="an output file of merge, in jsonl")
    split.add_argument("-o", "--output", required=True, type=Path, metavar="NEW")
    split.add_argument("--memory", type=Path, metavar="FILE")
    split.add_argument("--replace", action="store_true")
    table = sub.add_parser(
        "table", allow_abbrev=False, help="print the table of weaknesses", epilog=EXIT_EPILOG
    )
    table.add_argument("--file", type=Path, metavar="FILE", help="print this extra table as well")
    return parser


def _inputs(files: list[str]) -> list[tuple[str, str]]:
    out = []
    for item in files:
        hint, sep, rest = item.partition("=")
        if sep and hint in HINTS and rest:
            out.append((hint, rest))
        else:
            out.append(("", item))
    return out


def _problem(text: str) -> None:
    sys.stderr.write(f"{PROGRAM}: {safe(text, 1000)}\n")


def _describe(finding: Finding) -> list[str]:
    first = finding.units[0]
    place = first.claim.place
    where = (
        first.claim.place.origin_text()
        if first.host == place.host
        else f"{first.host}:{place.port}"
    )
    name = f"  {finding.row.place} {first.shown_name!r}" if first.shown_name and finding.row else ""
    title = finding.row.name if finding.row else first.claim.title
    members = sorted({f"{u.claim.tool} {u.claim.tool_id}" for u in finding.units})
    lines = [
        (
            f"{finding.id}  [{finding.severity}]  {safe(title, 80)}   "
            f"{safe(where, 80)}{safe(name, 60)}"
        ),
        f"      {safe(', '.join(members), 200)}",
    ]
    lines.extend(f"      same because: {safe(r, 300)}" for r in finding.reasons)
    if finding.severity_differs:
        lines.append(
            "      severities differ: "
            + ", ".join(f"{t} {w}" for t, w in finding.severity_by_tool.items())
            + f"; the highest, {finding.severity}, is kept"
        )
    return lines


def _summary(result: Result, output: str, stream: object) -> list[str]:
    info = result.info
    outcome = result.outcome
    results = sum(f.results for f in info.files)
    lines = [
        f"{results} results from {len(info.files)} files, {len(outcome.findings)} findings, "
        f"{len(outcome.perhaps)} perhaps the same"
        + (f" (see {safe(output)}.perhaps.txt)" if outcome.perhaps and output != "-" else "")
    ]
    joined = [f for f in outcome.findings if len({u.claim.tool for u in f.units}) > 1]
    for finding in joined[:SHOWN]:
        lines.extend(_describe(finding))
    if len(joined) > SHOWN:
        lines.append(
            f"{len(joined) - SHOWN} more findings joined across tools are not shown here, "
            f"they are in {safe(output)}"
        )
    if info.outside:
        lines.append(
            f"{sum(len(o.refs) for o in info.outside)} results are outside the scope and set apart"
        )
    if info.without_row and len({f.tool for f in info.files}) > 1:
        lines.append(
            f"{info.without_row} results have no row in the table, so they are only joined "
            "with repeats of themselves or by the same CVE (see: samefinding table). Most often:"
        )
        lines.extend(
            f"      {t} {safe(i, 80)}  {c}" for t, i, c in info.unmatched[:SHOWN_UNMATCHED]
        )
    if info.notes:
        lines.append(
            f"{len(info.notes)} notes are in the output: limits that were reached, partial lists, "
            "variants that are not in the table"
        )
    if outcome.unplaced:
        lines.append(f"{outcome.unplaced} results name no host and were not compared")
    ignored = sum(1 for f in info.files for s in f.skips if not s.fatal)
    if ignored:
        lines.append(f"{ignored} results were ignored on purpose (see the skipped records)")
    del stream
    return lines


def _request(args: argparse.Namespace) -> Request | int:
    if args.max_file_mib < 1:
        _problem("--max-file-mib must be at least 1")
        return 2
    if args.with_evidence and args.output == "-":
        _problem("--with-evidence writes to a file only: evidence can hold passwords and cookies")
        return 2
    try:
        table = load_with(args.table)
        scope = Scope.parse(read_small(args.scope)) if args.scope else None
        apart = set() if args.no_memory else memory.load(args.memory or memory.default_path())
    except (TableError, ScopeError, memory.MemoryFileError, InputError) as error:
        _problem(str(error))
        return 1
    limits = Limits(max_file_bytes=args.max_file_mib * MIB)
    return Request(_inputs(args.files), limits, table, apart, scope, args.with_evidence, _version())


def _write(result: Result, args: argparse.Namespace) -> None:
    chunks = (
        jsonl(result.info, result.outcome.findings, result.outcome.perhaps)
        if args.format == "jsonl"
        else sarif(result.info, result.outcome.findings, result.outcome.perhaps)
    )
    if args.output == "-":
        for chunk in chunks:
            sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        return
    out = Path(args.output)
    side = out.with_name(out.name + ".perhaps.txt")
    if result.outcome.perhaps and side.exists() and not args.replace:
        raise InputError(f"{side} exists already, use --replace to overwrite it")
    write_private(out, chunks, replace=args.replace)
    if result.outcome.perhaps:
        write_private(
            side, perhaps_text(result.outcome.perhaps, result.titles), replace=args.replace
        )
    elif side.exists():
        if args.replace:
            side.unlink()
        else:
            _problem(f"{side} is older and belongs to another run, there are no doubts in this one")


def _is_input(output: str, inputs: list[tuple[str, str]]) -> bool:
    if output == "-":
        return False
    for _hint, path in inputs:
        try:
            if path != "-" and Path(output).exists() and Path(output).samefile(path):
                return True
        except OSError:
            continue
    return False


def _merge(args: argparse.Namespace) -> int:
    request = _request(args)
    if isinstance(request, int):
        return request
    if _is_input(args.output, request.inputs):
        _problem("the output file is one of the input files")
        return 2
    try:
        result = run(request)
        result.info.remembered = len(request.apart)
        _write(result, args)
    except (InternalError, InputError) as error:
        _problem(str(error))
        return 1
    return _finish(result, args.output, quiet=args.quiet, to_stdout=args.output == "-")


def _finish(result: Result, output: str, *, quiet: bool, to_stdout: bool) -> int:
    lines = _summary(result, output, None)
    if not quiet:
        target = sys.stderr if to_stdout else sys.stdout
        target.write("\n".join(lines) + "\n")
    missing = [(f, s) for f in result.info.files for s in f.skips if s.fatal]
    if not missing:
        return 0
    for report, skip in missing[:MAX_PROBLEMS]:
        _problem(f"{report.path}: {skip.reason} (result {skip.ref})")
    if len(missing) > MAX_PROBLEMS:
        _problem(
            f"{len(missing) - MAX_PROBLEMS} more problems are in the skipped records of the output"
        )
    _problem("not everything could be read, so the output is incomplete")
    return 3


def _split(args: argparse.Namespace) -> int:
    try:
        records = read_records(args.file, Limits())
        lines, pairs = rewrite(records, args.finding)
        memory_path = args.memory or memory.default_path()
        known = memory.load(memory_path)
        memory_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_private(args.output, lines, replace=args.replace)
        write_private(memory_path, [memory.render(known | pairs)], replace=True)
    except (SplitError, InputError, memory.MemoryFileError) as error:
        _problem(str(error))
        return 1
    except OSError as error:
        _problem(f"cannot write: {error.strerror}")
        return 1
    sys.stdout.write(
        f"{safe(args.finding)} split, {len(pairs)} pairs remembered in {safe(str(memory_path))}\n"
    )
    return 0


def _table(args: argparse.Namespace) -> int:
    try:
        table = load_with(args.file) if args.file else load_default()
    except TableError as error:
        _problem(str(error))
        return 1
    for row in table.rows:
        origin = "seen in a run" if row.source == "run" else "from documentation"
        sys.stdout.write(f"{row.id}  {safe(row.name)}  (place: {row.place}, {origin})\n")
        for member in row.members:
            extra = f" {safe(member.variant)}" if member.variant else ""
            weak = f"  perhaps only: {safe(member.why)}" if member.strength == "perhaps" else ""
            sys.stdout.write(f"    {member.tool} {safe(member.tool_id)}{extra}{weak}\n")
    return 0


def _terminate(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def main() -> int:
    if sys.stdout is None:
        sys.exit(f"{PROGRAM}: there is no standard output")
    args = _parser().parse_args()
    signal.signal(signal.SIGTERM, _terminate)
    try:
        try:
            code = {"merge": _merge, "split": _split, "table": _table}[args.command](args)
        finally:
            sys.stdout.flush()
    except KeyboardInterrupt:
        return 128 + signal.SIGINT
    except OSError as error:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        if error.errno != CLOSED_PIPE:
            sys.stderr.write(f"{PROGRAM}: {error.strerror}\n")
            return 1
        return 0
    return code
