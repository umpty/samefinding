import re
from collections.abc import Iterator
from io import BufferedReader

from samefinding.fields import burp_severity, clean_name, cves_in
from samefinding.model import Claim, Ctx, Link, Parsed, Skip
from samefinding.place import is_ip, parse_place
from samefinding.text import clip
from samefinding.xmlstream import Event, ReadError, Spec, stream

MAX_LOCATION = 4096
_KINDS = (
    "cookie|parameter|header|URL path folder|URL path filename|"
    "body parameter|JSON parameter|XML parameter"
)
_LOCATION = re.compile(rf"^(?P<path>.*?) \[(?P<name>.+) (?P<kind>{_KINDS})\]$", re.DOTALL)


def burp_type(raw: str) -> str:
    text = raw.strip()
    try:
        number = int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return ""
    return f"0x{number:08x}" if 0 <= number < 1 << 32 else ""


def _claim(event: Event, ref: str, where: str, ctx: Ctx) -> Parsed | Skip:
    limits = ctx.limits
    node = event.node
    tool_id = burp_type(node.child_text("type"))
    if not tool_id:
        return Skip(ref, "the issue has no usable type number, so it cannot be told what it is")
    host_node = node.find("host")
    host_text = host_node.text.strip() if host_node is not None else ""
    address = host_node.attrs.get("ip", "").strip() if host_node is not None else ""
    path = node.child_text("path").split("#", 1)[0]
    place = parse_place(host_text + path if path.startswith("/") else host_text, limits)
    location = node.child_text("location")
    names: tuple[str, ...] = ()
    kind = "unknown"
    match = _LOCATION.match(location) if len(location) <= MAX_LOCATION else None
    if match:
        cleaned = clean_name(match.group("name"))
        names = (cleaned,) if cleaned else ()
        kind = match.group("kind") if match.group("kind") in ("cookie", "parameter") else "other"
    classes = node.child_text("vulnerabilityClassifications")
    evidence = None
    if ctx.keep:
        evidence = clip(
            " ".join(rr.text for rr in node.findall("requestresponse"))
            + node.child_text("issueDetail"),
            12000,
        )
    claim = Claim(
        ref=ref,
        tool="burp",
        tool_id=tool_id,
        variant="",
        title=clip(node.child_text("name") or tool_id, 300),
        place=place,
        where=where,
        names=names,
        name_kind=kind,
        cves=cves_in(classes),
        severity=burp_severity(node.child_text("severity")),
        severity_raw=clip(node.child_text("severity"), 40),
        evidence=evidence,
    )
    links = []
    if address and is_ip(address) and place.host and not place.is_ip:
        links.append(Link(place.host, address))
    return Parsed([claim], links)


def read(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    count = 0
    spec = Spec("issues", frozenset({"issue"}))
    try:
        for event in stream(handle, spec, ctx.limits):
            count += 1
            ref = f"{ctx.file_no}:{count}"
            if event.broken:
                yield Skip(ref, event.broken)
            else:
                yield _claim(event, ref, f"issue {count}", ctx)
    except ReadError as error:
        yield Skip(f"{ctx.file_no}:{count + 1}", f"{error}; nothing after this point was read")
