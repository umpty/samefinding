import re
from collections.abc import Iterator
from dataclasses import replace
from io import BufferedReader

from samefinding.fields import cves_in
from samefinding.limits import Limits
from samefinding.model import UNKNOWN, Claim, Ctx, Link, Parsed, Skip
from samefinding.place import Place, is_ip, parse_place
from samefinding.text import clip
from samefinding.xmlstream import Event, Node, ReadError, Spec, stream

_STATE = re.compile(r"\b(NOT VULNERABLE|LIKELY VULNERABLE|VULNERABLE)\b")
_STATES = {
    "NOT VULNERABLE": "not-vulnerable",
    "LIKELY VULNERABLE": "likely",
    "VULNERABLE": "vulnerable",
}
SCRIPT_NODES_SEEN = 5000
OUTPUT_LIMIT = 4000


def _script_state(script: Node) -> str:
    text = script.attrs.get("output", "")
    for elem in script.children:
        if elem.tag == "elem" and elem.attrs.get("key") == "state":
            text += " " + elem.text
    match = _STATE.search(text.upper())
    if match is None:
        return "error" if text.strip().upper().startswith("ERROR") else "reported"
    return _STATES[match.group(1)]


def _script_cves(script: Node) -> tuple[str, ...]:
    texts = [script.attrs.get("id", "")]
    pending = list(script.children)
    seen = 0
    while pending and seen < SCRIPT_NODES_SEEN:
        node = pending.pop()
        seen += 1
        texts.append(node.text)
        pending.extend(node.children)
    return cves_in(*texts)


def _host(event: Event, limits: Limits) -> tuple[Place, list[Link]]:
    host = next((a for a in reversed(event.ancestors) if a.tag == "host"), None)
    address = ""
    name = ""
    if host is not None:
        for child in host.children:
            if (
                child.tag == "address"
                and child.attrs.get("addrtype") in ("ipv4", "ipv6")
                and not address
            ):
                address = child.attrs.get("addr", "")
            if child.tag == "hostnames":
                for hostname in child.findall("hostname"):
                    if hostname.attrs.get("type") == "user" and not name:
                        name = hostname.attrs.get("name", "")
    place = parse_place(name or address, limits, with_path=False)
    links: list[Link] = []
    if place.host and address and is_ip(address) and not place.is_ip:
        links.append(Link(place.host, address))
    return place, links


def _port_claims(event: Event, base: Place, ref: str, ctx: Ctx) -> list[Claim]:
    node = event.node
    state_node = node.find("state")
    state = state_node.attrs.get("state", "unknown") if state_node is not None else "unknown"
    service = node.find("service")
    service_name = service.attrs.get("name", "") if service is not None else ""
    tunnel = service.attrs.get("tunnel", "") if service is not None else ""
    scheme = {"http": "https" if tunnel == "ssl" else "http", "https": "https"}.get(service_name)
    try:
        port: int | None = int(node.attrs.get("portid", ""))
    except ValueError:
        port = None
    place = replace(base, port=port, scheme=scheme)
    protocol = node.attrs.get("protocol", "")
    title = f"{service_name or 'unknown'} on {protocol}/{port}"
    claims = [
        Claim(ref, "nmap", "service", protocol, title, place, "port", severity="info", state=state)
    ]
    claims.extend(_script_claim(s, place, ref, "script", ctx) for s in node.findall("script"))
    return claims


def _script_claim(script: Node, place: Place, ref: str, where: str, ctx: Ctx) -> Claim:
    script_id = clip(script.attrs.get("id", "") or "unknown-script", 200)
    return Claim(
        ref,
        "nmap",
        script_id,
        "",
        script_id,
        place,
        where,
        cves=_script_cves(script),
        severity=UNKNOWN,
        state=_script_state(script),
        evidence=clip(script.attrs.get("output", ""), OUTPUT_LIMIT) if ctx.keep else None,
    )


def read(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    count = 0
    spec = Spec("nmaprun", frozenset({"port", "hostscript"}), keep=frozenset({"hostnames"}))
    try:
        for event in stream(handle, spec, ctx.limits):
            count += 1
            ref = f"{ctx.file_no}:{count}"
            if event.broken:
                yield Skip(ref, event.broken)
                continue
            place, links = _host(event, ctx.limits)
            if place.host is None:
                yield Skip(ref, "the host has no usable address or name")
            elif event.node.tag == "port":
                yield Parsed(_port_claims(event, place, ref, ctx), links)
            else:
                claims = [
                    _script_claim(s, place, ref, "host script", ctx)
                    for s in event.node.findall("script")
                ]
                if claims:
                    yield Parsed(claims, links)
                else:
                    yield Skip(ref, "the host script block holds no script", fatal=False)
    except ReadError as error:
        yield Skip(f"{ctx.file_no}:{count + 1}", f"{error}; nothing after this point was read")
