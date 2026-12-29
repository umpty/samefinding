import codecs
import json
from collections.abc import Iterator
from dataclasses import replace
from io import BufferedReader

from samefinding.fields import as_dict, as_str, clean_name, cves_in, nuclei_severity, str_list
from samefinding.limits import Limits
from samefinding.model import Claim, Ctx, Link, Parsed, Skip
from samefinding.place import Place, is_ip, parse_place
from samefinding.text import clip

CHUNK = 1 << 20
MAX_PORT = 65535


def _place(data: dict[str, object], limits: Limits) -> Place:
    place = parse_place(as_str(data.get("matched-at"), limits.max_location_chars), limits)
    host_place = parse_place(
        as_str(data.get("url"), limits.max_location_chars)
        or as_str(data.get("host"), limits.max_location_chars),
        limits,
    )
    if place.host is None:
        return host_place
    if (
        place.host != as_str(data.get("host"), 300).lower().rstrip(".")
        and place.host != host_place.host
    ):
        return place
    port_text = as_str(data.get("port"), 10)
    if place.port is None and port_text.isdigit() and 0 < int(port_text) <= MAX_PORT:
        place = replace(place, port=int(port_text))
    scheme = as_str(data.get("scheme"), 10).lower()
    if place.scheme is None and scheme in ("http", "https"):
        place = replace(place, scheme=scheme)
    return place


def _claim(data: dict[str, object], ref: str, where: str, ctx: Ctx) -> Parsed | Skip:
    limits = ctx.limits
    tool_id = as_str(data.get("template-id"), 300)
    if not tool_id:
        return Skip(ref, "the object has no template-id, so it is not a nuclei result")
    if data.get("matcher-status") is False:
        return Skip(ref, "matcher-status is false, so the template did not match", fatal=False)
    info = as_dict(data.get("info"))
    classification = as_dict(info.get("classification"))
    cve_ids = " ".join(str_list(classification.get("cve-id"), limits))
    place = _place(data, limits)
    names = tuple(
        n for n in (clean_name(v) for v in str_list(data.get("extracted-results"), limits)) if n
    )
    name_kind = "extracted"
    fuzzed = clean_name(as_str(data.get("fuzzing_parameter"), limits.max_name_chars))
    if fuzzed:
        names = (fuzzed,)
        name_kind = {
            "query": "parameter",
            "body": "parameter",
            "path": "parameter",
            "cookie": "cookie",
        }.get(as_str(data.get("fuzzing_position"), 40), "other")
    evidence = None
    if ctx.keep:
        evidence = clip(
            " | ".join(str_list(data.get("extracted-results"), limits))
            + "\n"
            + as_str(data.get("request"), 4000)
            + "\n"
            + as_str(data.get("response"), 4000),
            12000,
        )
    title = as_str(info.get("name"), 300) or tool_id
    matcher = as_str(data.get("matcher-name"), 200)
    if matcher:
        title = f"{title} ({matcher})"
    claim = Claim(
        ref=ref,
        tool="nuclei",
        tool_id=tool_id,
        variant=matcher,
        title=title,
        place=place,
        where=where,
        names=names,
        name_kind=name_kind,
        method=as_str(data.get("fuzzing_method"), 16).upper(),
        cves=cves_in(cve_ids, tool_id),
        severity=nuclei_severity(as_str(info.get("severity"), 40)),
        severity_raw=as_str(info.get("severity"), 40),
        evidence=evidence,
    )
    links = []
    address = as_str(data.get("ip"), 100)
    if place.host and address and is_ip(address) and not place.is_ip:
        links.append(Link(place.host, address))
    notes = []
    extracted = data.get("extracted-results")
    if isinstance(extracted, list) and len(extracted) > limits.max_names_per_result:
        notes.append(
            f"result {ref} lists {len(extracted)} extracted values, "
            f"only the first {limits.max_names_per_result} were used"
        )
    return Parsed([claim], links, notes)


class _TooLargeError(Exception):
    pass


def _lines(handle: BufferedReader, limits: Limits) -> Iterator[tuple[int, bytes | None]]:
    number = 0
    total = 0
    while True:
        line = handle.readline(limits.max_record_bytes + 1)
        if not line:
            return
        number += 1
        total += len(line)
        oversize = len(line) > limits.max_record_bytes and not line.endswith(b"\n")
        while oversize:
            rest = handle.readline(CHUNK)
            total += len(rest)
            if total > limits.max_file_bytes:
                raise _TooLargeError
            oversize = bool(rest) and not rest.endswith(b"\n")
            if not oversize:
                yield number, None
                break
        else:
            if total > limits.max_file_bytes:
                raise _TooLargeError
            yield number, line


def read_lines(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    limits = ctx.limits
    try:
        for number, line in _lines(handle, limits):
            ref = f"{ctx.file_no}:{number}"
            if line is None:
                yield Skip(ref, f"the line is longer than {limits.max_record_bytes} bytes")
            elif line.strip():
                yield _from_text(line, ref, f"line {number}", ctx)
    except _TooLargeError:
        yield Skip(f"{ctx.file_no}:end", f"the file is larger than {limits.max_file_bytes} bytes")


def _from_text(raw: bytes, ref: str, where: str, ctx: Ctx) -> Parsed | Skip:
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError, RecursionError:
        return Skip(ref, "the text is not valid JSON")
    if not isinstance(data, dict):
        return Skip(ref, "the value is not a JSON object")
    return _claim(as_dict(data), ref, where, ctx)


class _ArrayReader:
    def __init__(self, handle: BufferedReader, ctx: Ctx) -> None:
        self.handle = handle
        self.ctx = ctx
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.json = json.JSONDecoder()
        self.buffer = ""
        self.position = 0
        self.started = False
        self.ended = False
        self.eof = False
        self.total = 0
        self.count = 0

    def _skip(self, reason: str) -> Skip:
        return Skip(
            f"{self.ctx.file_no}:{self.count + 1}",
            reason + ", and the rest of the file cannot be read",
        )

    def _fill(self) -> None:
        chunk = self.handle.read(CHUNK)
        self.total += len(chunk)
        if self.total > self.ctx.limits.max_file_bytes:
            raise _TooLargeError
        self.eof = not chunk
        self.buffer = self.buffer[self.position :] + self.decoder.decode(chunk, final=self.eof)
        self.position = 0

    def _finished(self) -> bool:
        return self.ended

    def _blank(self) -> bool:
        while self.position < len(self.buffer) and self.buffer[self.position] in " \t\r\n,":
            self.position += 1
        return self.position >= len(self.buffer)

    def _next(self) -> Parsed | Skip | None:
        try:
            item, end = self.json.raw_decode(self.buffer, self.position)
        except RecursionError:
            self.ended = True
            return self._skip("the value is nested too deep")
        except ValueError:
            if self.eof or len(self.buffer) - self.position > self.ctx.limits.max_record_bytes:
                self.ended = True
                return self._skip("the element is cut off, not valid, or too large")
            return None
        self.count += 1
        self.position = end
        ref = f"{self.ctx.file_no}:{self.count}"
        if isinstance(item, dict):
            return _claim(as_dict(item), ref, f"element {self.count}", self.ctx)
        return Skip(ref, "the element is not a JSON object")

    def run(self) -> Iterator[Parsed | Skip]:
        while not self.ended:
            self._fill()
            while not self._blank():
                if not self.started:
                    self.started = self.buffer[self.position] == "["
                    if not self.started:
                        self.ended = True
                        yield Skip(f"{self.ctx.file_no}:1", "the file is not a JSON array")
                        return
                    self.position += 1
                elif self.buffer[self.position] == "]":
                    self.ended = True
                    break
                else:
                    item = self._next()
                    if item is None:
                        break
                    yield item
                    if self._finished():
                        return
            if self.eof and not self._finished():
                yield Skip(
                    f"{self.ctx.file_no}:end", "the array is not closed, the file is cut off"
                )
                return


def read_array(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    try:
        yield from _ArrayReader(handle, ctx).run()
    except _TooLargeError:
        yield Skip(
            f"{ctx.file_no}:end", f"the file is larger than {ctx.limits.max_file_bytes} bytes"
        )


def read(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    head = handle.peek(4096).lstrip(b" \t\r\n\xef\xbb\xbf")
    if head.startswith(b"["):
        yield from read_array(handle, ctx)
    else:
        yield from read_lines(handle, ctx)
