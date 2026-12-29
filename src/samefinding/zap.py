import json
from collections.abc import Iterator
from dataclasses import dataclass
from io import BufferedReader

from samefinding.fields import as_dict, as_list, as_str, clean_name, zap_severity
from samefinding.model import Claim, Ctx, Parsed, Skip
from samefinding.place import parse_place
from samefinding.text import clip
from samefinding.xmlstream import Event, Node, ReadError, Spec, stream

LEAF_LIMIT = 2000
INSTANCE_LIMIT = 4000
EVIDENCE_LIMIT = 4000


@dataclass(frozen=True, slots=True)
class Parts:
    site: dict[str, str]
    alert: dict[str, str]
    instance: dict[str, str]


def _claim(parts: Parts, ref: str, where: str, ctx: Ctx) -> Parsed | Skip:
    alert = parts.alert
    plugin = alert.get("pluginid", "").strip()
    alert_ref = alert.get("alertRef", "").strip()
    tool_id = plugin or alert_ref.split("-", 1)[0]
    if not tool_id:
        return Skip(ref, "the alert has no pluginid, so it is not a ZAP result")
    variant = alert_ref if alert_ref and alert_ref != tool_id else ""
    limits = ctx.limits
    place = parse_place(parts.instance.get("uri") or None, limits)
    if place.host is None:
        place = parse_place(parts.site.get("name") or parts.site.get("host") or None, limits)
    param = clean_name(parts.instance.get("param", ""))
    risk = alert.get("riskcode", "")
    evidence = None
    if ctx.keep:
        evidence = clip(
            parts.instance.get("evidence", "") + "\n" + parts.instance.get("attack", ""),
            EVIDENCE_LIMIT,
        )
    claim = Claim(
        ref=ref,
        tool="zap",
        tool_id=tool_id,
        variant=variant,
        title=clip(alert.get("alert") or alert.get("name") or tool_id, 300),
        place=place,
        where=where,
        names=(param,) if param else (),
        method=clip(parts.instance.get("method", "").strip().upper(), 16),
        severity=zap_severity(risk),
        severity_raw=clip(risk, 20),
        evidence=evidence,
        systemic=alert.get("systemic", "").lower() == "true",
    )
    notes = []
    if claim.systemic:
        notes.append(
            f"file {ctx.file_no}: ZAP marks the alert {claim.title!r} as systemic, so it lists "
            "examples of the places and not all of them"
        )
    return Parsed([claim], notes=notes)


def _leaf_text(node: Node, limit: int = LEAF_LIMIT) -> dict[str, str]:
    return {
        child.tag: clip(child.text.strip(), limit) for child in node.children if not child.children
    }


class _XmlState:
    def __init__(self) -> None:
        self.count = 0
        self.alerts = 0


def _xml_event(event: Event, state: _XmlState, ctx: Ctx) -> Parsed | Skip | None:
    site = next((a for a in reversed(event.ancestors) if a.tag == "site"), None)
    site_data = dict(site.attrs) if site is not None else {}
    if event.kind == "close":
        state.alerts += 1
        if event.node.records:
            return None
        state.count += 1
        parts = Parts(site_data, _leaf_text(event.node), {})
        return _claim(parts, f"{ctx.file_no}:{state.count}", f"alert {state.alerts}", ctx)
    alert = next((a for a in reversed(event.ancestors) if a.tag == "alertitem"), None)
    state.count += 1
    ref = f"{ctx.file_no}:{state.count}"
    if event.broken:
        return Skip(ref, event.broken)
    parts = Parts(
        site_data,
        _leaf_text(alert) if alert is not None else {},
        _leaf_text(event.node, INSTANCE_LIMIT),
    )
    return _claim(parts, ref, f"alert {state.alerts + 1}, instance", ctx)


def read_xml(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    state = _XmlState()
    spec = Spec("OWASPZAPReport", frozenset({"instance"}), frozenset({"alertitem"}))
    try:
        for event in stream(handle, spec, ctx.limits):
            item = _xml_event(event, state, ctx)
            if item is not None:
                yield item
    except ReadError as error:
        yield Skip(
            f"{ctx.file_no}:{state.count + 1}", f"{error}; nothing after this point was read"
        )


def read_json(handle: BufferedReader, ctx: Ctx) -> Iterator[Parsed | Skip]:
    limits = ctx.limits
    raw = handle.read(limits.max_json_document_bytes + 1)
    if len(raw) > limits.max_json_document_bytes:
        yield Skip(
            f"{ctx.file_no}:1",
            f"a ZAP JSON file larger than {limits.max_json_document_bytes} bytes is not read, "
            "use the XML report",
        )
        return
    try:
        document = as_dict(json.loads(raw.decode("utf-8", errors="replace")))
    except ValueError, RecursionError:
        yield Skip(f"{ctx.file_no}:1", "the text is not valid JSON")
        return
    del raw
    sites = as_list(document.get("site"))
    if "site" not in document:
        yield Skip(f"{ctx.file_no}:1", "the JSON has no site list, so it is not a ZAP report")
        return
    count = 0
    for site_obj in sites:
        site = {k.lstrip("@"): as_str(v) for k, v in as_dict(site_obj).items()}
        for number, alert_obj in enumerate(as_list(as_dict(site_obj).get("alerts")), 1):
            alert_raw = as_dict(alert_obj)
            alert = {
                k: ("true" if v is True else as_str(v))
                for k, v in alert_raw.items()
                if not isinstance(v, list | dict)
            }
            instances = [as_dict(i) for i in as_list(alert_raw.get("instances"))]
            for instance in instances or [{}]:
                count += 1
                inst = {k: as_str(v, INSTANCE_LIMIT) for k, v in instance.items()}
                yield _claim(
                    Parts(site, alert, inst), f"{ctx.file_no}:{count}", f"alert {number}", ctx
                )
