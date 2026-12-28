import json
from pathlib import Path

from samefinding.fields import as_dict, as_list
from samefinding.limits import Limits
from samefinding.match import Finding
from samefinding.pipeline import Request, Result, run
from samefinding.scope import Scope
from samefinding.table import Table, load_default

DATA = Path(__file__).parent / "data"


def merge(
    *files: Path | str,
    table: Table | None = None,
    scope: Scope | None = None,
    apart: set[frozenset[str]] | None = None,
    limits: Limits | None = None,
    with_evidence: bool = False,
) -> Result:
    inputs = []
    for item in files:
        text = str(item)
        hint, sep, rest = text.partition("=")
        inputs.append(
            (hint, rest) if sep and hint in ("nuclei", "zap", "burp", "nmap") else ("", text)
        )
    request = Request(
        inputs,
        limits or Limits(),
        table or load_default(),
        apart or set(),
        scope,
        with_evidence,
        "test",
    )
    return run(request)


def refs_of(result: Result) -> set[str]:
    return {u.claim.ref for f in result.outcome.findings for u in f.units}


def find(result: Result, row: str, **where: str | None) -> list[Finding]:
    out = []
    for finding in result.outcome.findings:
        if finding.row is None or finding.row.id != row:
            continue
        first = finding.units[0]
        if "name" in where and first.name != where["name"]:
            continue
        if "path" in where and first.claim.place.path != where["path"]:
            continue
        out.append(finding)
    return out


def nuclei_line(
    template: str,
    *,
    matched: str = "https://shop.test:8443",
    matcher: str | None = None,
    severity: str = "info",
    extracted: list[str] | None = None,
    **extra: object,
) -> str:
    data: dict[str, object] = {
        "template-id": template,
        "info": {"name": template.replace("-", " "), "severity": severity},
        "host": "shop.test",
        "matched-at": matched,
    }
    if matcher:
        data["matcher-name"] = matcher
    if extracted is not None:
        data["extracted-results"] = extracted
    if "matcher_status" in extra:
        data["matcher-status"] = extra.pop("matcher_status")
    data.update(extra)
    return json.dumps(data)


def zap_xml(alerts: list[dict[str, object]], site: str = "https://shop.test:8443") -> str:
    out = [
        '<?xml version="1.0"?><OWASPZAPReport version="2.17.1">',
        f'<site name="{site}" host="shop.test" port="8443" ssl="true"><alerts>',
    ]
    for alert in alerts:
        out.append("<alertitem>")
        out.extend(
            f"<{key}>{alert[key]}</{key}>"
            for key in ("pluginid", "alertRef", "alert", "riskcode", "confidence")
            if key in alert
        )
        out.append("<instances>")
        for inst in as_list(alert.get("instances")):
            out.append("<instance>")
            out.extend(f"<{key}>{value}</{key}>" for key, value in as_dict(inst).items())
            out.append("</instance>")
        out.append("</instances></alertitem>")
    out.append("</alerts></site></OWASPZAPReport>")
    return "".join(out)


def burp_xml(issues: list[dict[str, str]], dtd: bool = True) -> str:
    head = '<?xml version="1.0"?>\n'
    if dtd:
        head += "<!DOCTYPE issues [\n<!ELEMENT issues (issue*)>\n<!ELEMENT issue ANY>\n]>\n"
    out = [head, '<issues burpVersion="2026.1" exportTime="now">']
    for issue in issues:
        out.append("<issue>")
        for key, value in issue.items():
            if key == "host":
                out.append(f'<host ip="{issue.get("ip", "")}">{value}</host>')
            elif key != "ip":
                out.append(f"<{key}><![CDATA[{value}]]></{key}>")
        out.append("</issue>")
    out.append("</issues>")
    return "".join(out)


def burp_issue(
    type_number: int, name: str, path: str = "/", location: str | None = None, **extra: str
) -> dict[str, str]:
    return {
        "serialNumber": "1",
        "type": str(type_number),
        "name": name,
        "host": "https://shop.test:8443",
        "path": path,
        "location": location or path,
        "severity": "Low",
        "confidence": "Certain",
        **extra,
    }


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path
