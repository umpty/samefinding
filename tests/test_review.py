import base64
import json
import time
from pathlib import Path

import pytest
from jsonschema import Draft4Validator
from tests.support import DATA, burp_issue, burp_xml, merge, nuclei_line, write, zap_xml
from tests.test_cli import run as run_cli
from tests.test_match import claim, joined, perhaps_between, run

from samefinding import match as match_module
from samefinding import nuclei, xmlstream, zap
from samefinding.fields import as_dict, as_list, as_str, burp_severity, clean_name
from samefinding.limits import Limits
from samefinding.match import Perhaps
from samefinding.model import Ctx, Skip
from samefinding.output import jsonl, perhaps_text, sarif
from samefinding.pipeline import Result
from samefinding.place import parse_place
from samefinding.scope import Scope, ScopeError
from samefinding.split import split_record
from samefinding.table import load_default

LIMITS = Limits()
CSP = "content-security-policy"
HEADERS = "http-missing-security-headers"
MARK = "MARK-9f3c71"


def outputs(result: Result) -> str:
    info, findings, perhaps = result.info, result.outcome.findings, result.outcome.perhaps
    text = b"".join(jsonl(info, findings, perhaps)).decode()
    text += b"".join(sarif(info, findings, perhaps)).decode()
    titles = {f.id: f.units[0].claim.title for f in findings}
    return text + b"".join(perhaps_text(perhaps, titles)).decode()


# 1. never finishing


def test_a_thousand_findings_with_one_key_all_get_an_id() -> None:
    claims = [
        claim("nuclei", "cookies-without-secure", at=f"https://shop.test:8443/p{i}", names=())
        for i in range(1000)
    ]
    began = time.perf_counter()
    outcome = run(*claims)
    assert time.perf_counter() - began < 20
    assert len({f.id for f in outcome.findings}) == len(outcome.findings) == 1000


def test_ten_thousand_results_of_one_weakness_finish_in_time() -> None:
    claims = [
        claim("zap", "10011", at=f"https://shop.test:8443/p{i}", names=("sid",))
        for i in range(5000)
    ] + [
        claim("nuclei", "cookies-without-secure", at=f"https://shop.test:8443/q{i}", names=())
        for i in range(5000)
    ]
    began = time.perf_counter()
    outcome = run(*claims)
    assert time.perf_counter() - began < 30
    assert len(outcome.findings) >= 5000


def test_ids_stay_the_same_when_other_results_are_added() -> None:
    many = [
        claim("nuclei", "cookies-without-secure", at=f"https://a.test/p{i}", names=())
        for i in range(40)
    ]
    before = {u.claim.ref: f.id for f in run(*many).findings for u in f.units}
    more = [*many, claim("zap", "10038", at="https://b.test/")]
    after = {u.claim.ref: f.id for f in run(*more).findings for u in f.units}
    assert all(after[ref] == before[ref] for ref in before)


# 2a. variants


def test_other_zap_variants_are_not_the_row() -> None:
    nuclei_claim = claim("nuclei", HEADERS, variant="x-frame-options", at="https://shop.test:8443")
    missing = claim("zap", "10020", variant="10020-1", at="https://shop.test:8443/", names=())
    twice = claim("zap", "10020", variant="10020-2", at="https://shop.test:8443/", names=())
    malformed = claim("zap", "10020", variant="10020-4", at="https://shop.test:8443/", names=())
    outcome = run(nuclei_claim, missing, twice, malformed)
    assert joined(outcome, nuclei_claim, missing)
    assert not joined(outcome, nuclei_claim, twice)
    assert not joined(outcome, nuclei_claim, malformed)
    assert all(u.row is None for f in outcome.findings for u in f.units if u.claim is twice)


@pytest.mark.parametrize(
    ("plugin", "variants", "other"),
    [
        ("10035", ("10035-2", "10035-3"), "strict-transport-security"),
        ("10038", ("10038-2", "10038-3"), CSP),
        ("10063", ("10063-2",), "permissions-policy"),
    ],
)
def test_other_variants_of_the_header_rules_are_not_joined(
    plugin: str, variants: tuple[str, ...], other: str
) -> None:
    nuclei_claim = claim("nuclei", HEADERS, variant=other, at="https://shop.test:8443")
    for variant in variants:
        odd = claim("zap", plugin, variant=variant, at="https://shop.test:8443/", names=())
        assert not joined(run(nuclei_claim, odd), nuclei_claim, odd)


def test_a_zap_report_without_references_is_compared_by_title() -> None:
    nuclei_claim = claim("nuclei", HEADERS, variant="x-frame-options", at="https://shop.test:8443")
    named = claim(
        "zap",
        "10020",
        title="Missing Anti-clickjacking Header",
        at="https://shop.test:8443/",
        names=(),
    )
    other = claim("zap", "10020", title="Something else", at="https://shop.test:8443/", names=())
    assert joined(run(nuclei_claim, named), nuclei_claim, named)
    outcome = run(nuclei_claim, other)
    assert not joined(outcome, nuclei_claim, other)
    assert perhaps_between(outcome, nuclei_claim, other)


# 2b. other query parameters, 2c. method, 2d. scripts


def test_two_pages_chosen_in_the_query_are_two_findings() -> None:
    zap_orders = claim(
        "zap", "40018", at="https://shop.test:8443/index.php?page=orders&id=%27", names=("id",)
    )
    nuclei_users = claim(
        "nuclei",
        "sqli-error-based",
        at="https://shop.test:8443/index.php?page=users&id=1",
        names=("id",),
        kind="parameter",
    )
    nuclei_orders = claim(
        "nuclei",
        "sqli-error-based",
        at="https://shop.test:8443/index.php?page=orders&id=1'",
        names=("id",),
        kind="parameter",
    )
    outcome = run(zap_orders, nuclei_users, nuclei_orders)
    assert not joined(outcome, zap_orders, nuclei_users)
    assert joined(outcome, zap_orders, nuclei_orders)
    assert perhaps_between(outcome, zap_orders, nuclei_users)
    assert "page" in outcome.perhaps[0].reason
    text = " ".join(u.claim.place.text() for f in outcome.findings for u in f.units)
    assert "page" in text
    assert "orders" not in text
    assert "users" not in text


def test_a_burp_result_without_a_query_is_compared_with_care() -> None:
    zap_claim = claim(
        "zap", "40018", at="https://shop.test:8443/index.php?page=orders&id=%27", names=("id",)
    )
    burp_claim = claim(
        "burp", "0x00100200", at="https://shop.test:8443/index.php", names=("id",), kind="parameter"
    )
    outcome = run(zap_claim, burp_claim)
    assert not joined(outcome, zap_claim, burp_claim)
    assert perhaps_between(outcome, zap_claim, burp_claim)


def test_results_of_two_different_methods_are_not_joined() -> None:
    post = claim("zap", "40012", at="https://shop.test:8443/form", names=("q",), method="POST")
    get = claim(
        "nuclei",
        "reflected-xss",
        at="https://shop.test:8443/form",
        names=("q",),
        kind="parameter",
        method="GET",
    )
    unknown = claim(
        "burp", "0x00200300", at="https://shop.test:8443/form", names=("q",), kind="parameter"
    )
    outcome = run(post, get, unknown)
    assert not joined(outcome, post, get)
    assert perhaps_between(outcome, post, get)


def test_two_scripts_of_one_page_are_two_findings() -> None:
    one = claim("zap", "10017", at="https://shop.test:8443/", names=("https://cdn-a.test/x.js",))
    two = claim("zap", "10017", at="https://shop.test:8443/", names=("https://cdn-b.test/y.js",))
    assert not joined(run(one, two), one, two)


# 3. secrets


def test_names_are_cut_before_the_value() -> None:
    assert clean_name("JSESSIONID=B7E1; Path=/x; HttpOnly") == "JSESSIONID"
    assert clean_name("sid") == "sid"
    assert clean_name("a\tb") == ""
    assert clean_name("=value") == ""
    assert clean_name("x" * 500) == ""
    assert clean_name("na\x1bme") == ""


def test_path_parameters_are_not_part_of_the_place() -> None:
    place = parse_place(f"https://shop.test/app/page;jsessionid={MARK}/x?a=1", LIMITS)
    assert place.path == "/app/page/x"
    assert MARK not in repr(place)


def test_a_session_cookie_in_extracted_results_gives_only_its_name(tmp_path: Path) -> None:
    line = nuclei_line(
        "missing-cookie-samesite-strict",
        extracted=[f"JSESSIONID={MARK}; Path=/shop; HttpOnly"],
        matched="shop.test:8443",
    )
    zap_text = zap_xml(
        [
            {
                "pluginid": "10054",
                "alertRef": "10054-1",
                "alert": "Cookie without SameSite Attribute",
                "instances": [{"uri": "https://shop.test:8443/", "param": "JSESSIONID"}],
            }
        ]
    )
    result = merge(write(tmp_path / "n.jsonl", line), write(tmp_path / "z.xml", zap_text))
    assert MARK not in outputs(result)
    assert len(result.outcome.findings) == 2
    assert len(result.outcome.perhaps) == 1


def test_a_marked_value_in_every_field_of_every_input_never_reaches_any_output(
    tmp_path: Path,
) -> None:
    nuclei_text = nuclei_line(
        "sqli-error-based",
        matched=f"https://u:{MARK}@shop.test:8443/item;sid={MARK}?id={MARK}&other={MARK}#{MARK}",
        extracted=[f"x={MARK}", MARK],
        request=f"GET /?x={MARK}",
        response=MARK,
        **{
            "curl-command": MARK,
            "fuzzing_parameter": f"id={MARK}",
            "fuzzing_position": "query",
            "ip": "192.0.2.7",
        },
    )
    cookie_text = nuclei_line(
        "cookies-without-secure", extracted=[f"sid={MARK}; Secure"], matched="shop.test:8443"
    )
    nuclei_path = write(tmp_path / "n.jsonl", nuclei_text + "\n" + cookie_text + "\n")
    zap_path = write(
        tmp_path / "z.xml",
        zap_xml(
            [
                {
                    "pluginid": "40018",
                    "alert": "SQL Injection",
                    "instances": [
                        {
                            "uri": f"https://shop.test:8443/item;sid={MARK}?id={MARK}&other={MARK}",
                            "param": f"id={MARK}",
                            "evidence": MARK,
                            "attack": MARK,
                            "otherinfo": MARK,
                            "method": "GET",
                        }
                    ],
                }
            ]
        ),
    )
    raw = base64.b64encode(f"Cookie: sid={MARK}".encode()).decode()
    issue = burp_issue(
        0x00100200,
        "SQL injection",
        f"/item;sid={MARK}?id={MARK}",
        f"/item [id={MARK} parameter]",
        issueDetail=MARK,
        requestresponse=raw,
    )
    burp_path = write(tmp_path / "b.xml", burp_xml([issue]))
    nmap_text = (
        '<nmaprun><host><address addr="192.0.2.7" addrtype="ipv4"/><hostnames>'
        '<hostname name="shop.test" type="user"/></hostnames>'
        f'<ports><port protocol="tcp" portid="8443"><state state="open"/>'
        f'<service name="http" product="{MARK}"/><script id="x" output="{MARK}">'
        f'<elem key="k">{MARK}</elem></script></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )
    nmap_path = write(tmp_path / "m.xml", nmap_text)
    result = merge(nuclei_path, zap_path, burp_path, nmap_path)
    assert MARK not in outputs(result)
    kept = merge(nuclei_path, zap_path, burp_path, nmap_path, with_evidence=True)
    assert MARK in b"".join(jsonl(kept.info, kept.outcome.findings, kept.outcome.perhaps)).decode()
    assert (
        MARK not in b"".join(sarif(kept.info, kept.outcome.findings, kept.outcome.perhaps)).decode()
    )


# 4. what a reader needs


def test_a_zap_parameter_is_shown_also_without_a_row() -> None:
    first = claim("zap", "90019", at="https://shop.test:8443/basket.jsp", names=("quantity",))
    second = claim("zap", "90019", at="https://shop.test:8443/basket.jsp", names=("price",))
    outcome = run(first, second)
    assert len(outcome.findings) == 2
    assert sorted(u.shown_name or "" for f in outcome.findings for u in f.units) == [
        "price",
        "quantity",
    ]


def sarif_of(result: Result) -> dict[str, object]:
    info, findings, perhaps = result.info, result.outcome.findings, result.outcome.perhaps
    return as_dict(json.loads(b"".join(sarif(info, findings, perhaps))))


def test_sarif_of_the_real_files_is_valid_and_tells_places_apart(
    sarif_schema: Draft4Validator,
) -> None:
    files = [DATA / n for n in ("nuclei.jsonl", "nuclei-dast.jsonl", "zap.xml", "nmap.xml")]
    document = sarif_of(merge(*files))
    assert not list(sarif_schema.iter_errors(document))
    results = as_list(as_dict(as_list(document["runs"])[0])["results"])
    messages = {as_str(as_dict(as_dict(r)["message"])["text"]) for r in results}
    assert any("/item" in m and "id" in m for m in messages)
    uris = {
        as_str(
            as_dict(as_dict(as_list(as_dict(r)["locations"])[0])["physicalLocation"]).get(
                "artifactLocation"
            )
            and as_dict(
                as_dict(as_dict(as_list(as_dict(r)["locations"])[0])["physicalLocation"])[
                    "artifactLocation"
                ]
            )["uri"]
        )
        for r in results
    }
    assert any(u.endswith("/item") for u in uris)
    assert any(u.endswith("/search") for u in uris)


def test_sarif_says_what_was_skipped_left_out_and_doubtful(
    tmp_path: Path, sarif_schema: Draft4Validator
) -> None:
    lines = [
        nuclei_line("cookies-without-secure", extracted=[], matched="shop.test:8443"),
        "{broken",
        nuclei_line("a", matched="https://out.test/"),
    ]
    scan = write(tmp_path / "n.jsonl", "\n".join(lines) + "\n")
    zap_path = write(
        tmp_path / "z.xml",
        zap_xml(
            [
                {
                    "pluginid": "10011",
                    "alert": "c",
                    "instances": [{"uri": "https://shop.test:8443/", "param": "sid"}],
                }
            ]
        ),
    )
    result = merge(scan, zap_path, scope=Scope.parse("shop.test\n"))
    document = sarif_of(result)
    assert not list(sarif_schema.iter_errors(document))
    run_ = as_dict(as_list(document["runs"])[0])
    invocation = as_dict(as_list(run_["invocations"])[0])
    assert invocation["executionSuccessful"] is False
    notes = " ".join(
        as_str(as_dict(as_dict(n)["message"])["text"])
        for n in as_list(invocation["toolExecutionNotifications"])
    )
    assert "1:2" in notes
    properties = as_dict(run_["properties"])
    assert as_dict(properties)["outside_scope"]
    assert as_dict(properties)["perhaps"]


# 5. table


def test_missing_common_rules_are_in_the_table() -> None:
    table = load_default()
    for tool, tool_id in (
        ("zap", "90037"),
        ("nuclei", "time-based-sqli"),
        ("nuclei", "linux-lfi-fuzz"),
        ("nuclei", "lfi-keyed"),
        ("nuclei", "generic-xxe"),
        ("nuclei", "reflection-ssti"),
        ("nuclei", "dom-xss"),
    ):
        assert table.lookup(tool, tool_id, "", "") is not None, (tool, tool_id)


def test_results_without_a_row_are_counted_by_tool_and_id(tmp_path: Path) -> None:
    lines = "\n".join(
        nuclei_line("odd-template", matched=f"https://shop.test:8443/p{i}") for i in range(3)
    )
    result = merge(write(tmp_path / "n.jsonl", lines))
    record = as_dict(json.loads(next(jsonl(result.info, result.outcome.findings, []))))
    rows = [as_dict(r) for r in as_list(record["without_table_row_by_id"])]
    assert rows == [{"tool": "nuclei", "id": "odd-template", "count": 3}]


def test_rows_never_seen_joining_two_tools_say_so() -> None:
    table = load_default()
    sources = {row.source for row in table.rows}
    assert sources == {"run", "documentation"}
    assert next(r for r in table.rows if r.id == "W-001").source == "run"
    assert next(r for r in table.rows if r.id == "W-020").source == "documentation"


# 6. split


def test_a_split_part_has_its_own_severity() -> None:
    finding: dict[str, object] = {
        "id": "F-1",
        "severity": "high",
        "results": [
            {
                "tool": "zap",
                "id": "1",
                "variant": "",
                "fingerprint": "a",
                "ref": "1:1",
                "severity": "low",
            },
            {
                "tool": "nuclei",
                "id": "2",
                "variant": "",
                "fingerprint": "b",
                "ref": "2:1",
                "severity": "high",
            },
        ],
    }
    parts, _pairs = split_record(finding)
    by_tool = {
        as_str(as_dict(p["severity_by_tool"]).get("zap")): p
        for p in parts
        if "zap" in as_dict(p["severity_by_tool"])
    }
    assert as_str(by_tool["low"]["severity"]) == "low"


def test_results_that_belong_together_stay_together_after_a_split() -> None:
    zap_one = claim("zap", "10038", variant="10038-1", at="https://shop.test:8443/a")
    nuclei_one = claim("nuclei", HEADERS, variant=CSP, at="https://shop.test:8443")
    nuclei_two = claim("nuclei", HEADERS, variant=CSP, at="https://shop.test:8443/b")
    first = run(zap_one, nuclei_one, nuclei_two)
    prints = {u.fingerprint for u in first.findings[0].units}
    apart = {
        frozenset((a.fingerprint, b.fingerprint))
        for a in first.findings[0].units
        for b in first.findings[0].units
        if a.claim.tool != b.claim.tool
    }
    assert prints
    outcome = run(zap_one, nuclei_one, nuclei_two, apart=apart)
    assert joined(outcome, nuclei_one, nuclei_two)
    assert not joined(outcome, zap_one, nuclei_one)


def test_a_split_is_remembered_for_other_pages_of_the_same_site() -> None:
    zap_one = claim("zap", "10038", variant="10038-1", at="https://shop.test:8443/a")
    nuclei_one = claim("nuclei", HEADERS, variant=CSP, at="https://shop.test:8443")
    first = run(zap_one, nuclei_one)
    units = first.findings[0].units
    apart = {frozenset((units[0].fingerprint, units[1].fingerprint))}
    zap_later = claim("zap", "10038", variant="10038-1", at="https://shop.test:8443/other/page")
    outcome = run(zap_later, nuclei_one, apart=apart)
    assert not joined(outcome, zap_later, nuclei_one)


# 7. nmap


NMAP_SKIPPED = (
    '<nmaprun><prescript><script id="pre" output="x"/></prescript>'
    '<host timedout="true"><address addr="192.0.2.7" addrtype="ipv4"/><ports>'
    '<port protocol="tcp" portid="80"><state state="open"/></port></ports></host>'
    '<postscript><script id="post" output="y"/></postscript>'
    '<runstats><finished exit="error"/></runstats></nmaprun>'
)


def test_nmap_parts_outside_the_ports_are_named(tmp_path: Path) -> None:
    report = merge(write(tmp_path / "m.xml", NMAP_SKIPPED)).info.files[0]
    reasons = " | ".join(s.reason for s in report.skips)
    assert "prescript" in reasons
    assert "postscript" in reasons
    assert "timed out" in reasons
    assert "did not finish" in reasons
    assert not report.complete


def test_an_nmap_file_without_a_finished_element_is_cut_off(tmp_path: Path) -> None:
    text = (
        '<nmaprun><host><address addr="192.0.2.7" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>'
    )
    report = merge(write(tmp_path / "m.xml", text)).info.files[0]
    assert not report.complete
    assert any("finished" in s.reason for s in report.skips)


def test_a_finished_nmap_file_is_complete() -> None:
    assert merge(DATA / "nmap.xml").info.files[0].complete


def test_a_systemic_zap_alert_is_marked(tmp_path: Path) -> None:
    text = zap_xml(
        [{"pluginid": "10038", "alert": "x", "instances": [{"uri": "https://shop.test:8443/a"}]}]
    ).replace("<instances>", "<systemic>true</systemic><instances>")
    result = merge(write(tmp_path / "z.xml", text))
    assert result.outcome.findings[0].units[0].claim.systemic
    assert "systemic" in " ".join(result.info.notes)


# 8. checks that were untested


def test_two_results_that_both_miss_a_part_are_never_joined() -> None:
    first = claim("zap", "10011", at="https://shop.test:8443/", names=())
    second = claim("zap", "10011", at="https://shop.test:8443/x", names=())
    assert not joined(run(first, second), first, second)


def test_kinds_of_names_for_parameter_rows() -> None:
    zap_claim = claim("zap", "40018", at="https://shop.test:8443/item?id=1", names=("id",))
    for kind in ("cookie", "other"):
        odd = claim(
            "burp", "0x00100200", at="https://shop.test:8443/item", names=("id",), kind=kind
        )
        assert not joined(run(zap_claim, odd), zap_claim, odd)


@pytest.mark.parametrize(
    "raw", ["a..b.test", "-a.test", "a" * 300 + ".test", "ex\x7fample.test", "a b.test"]
)
def test_bad_host_names_are_no_place(raw: str) -> None:
    assert parse_place(f"https://{raw}/", LIMITS).host is None


def test_location_limits() -> None:
    assert parse_place("https://a.test/" + "x" * 3000, Limits(max_location_chars=100)).host is None
    assert parse_place("https://a.test/\x00", LIMITS).host is None


def test_reading_stops_at_the_size_limit_in_every_reader(tmp_path: Path) -> None:
    small = Limits(max_file_bytes=500, max_json_document_bytes=10, max_record_bytes=100)
    ctx = Ctx(1, small, keep=False)
    xml_path = tmp_path / "big.xml"
    xml_path.write_bytes(b"<OWASPZAPReport>" + b"<a>x</a>" * 500 + b"</OWASPZAPReport>")
    spec = xmlstream.Spec("OWASPZAPReport", frozenset({"b"}))
    with xml_path.open("rb") as handle, pytest.raises(xmlstream.ReadError, match="larger than"):
        list(xmlstream.stream(handle, spec, small))
    lines = tmp_path / "big.jsonl"
    lines.write_text((nuclei_line("a") + "\n") * 20)
    array = tmp_path / "big.json"
    array.write_text("[" + (nuclei_line("a") + ",") * 20 + "{}]")
    document = tmp_path / "zap.json"
    document.write_bytes(b'{"site": [' + b" " * 50 + b"]}")
    for path, reader in ((lines, nuclei.read), (array, nuclei.read), (document, zap.read_json)):
        with path.open("rb") as handle:
            reasons = [s.reason for s in reader(handle, ctx) if isinstance(s, Skip)]
        assert reasons
        assert "larger than" in reasons[-1]


def test_the_comparison_budget_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(match_module, "MAX_COMPARISONS", 50)
    claims = [
        claim("nuclei", "cookies-without-secure", at=f"https://shop.test:8443/p{i}", names=())
        for i in range(200)
    ]
    outcome = run(*claims)
    assert any("stopped after 50 comparisons" in n for n in outcome.notes)


def test_hostile_text_is_escaped_in_the_perhaps_file() -> None:
    text = b"".join(
        perhaps_text([Perhaps("F-1", "F-2", "bad\x1b[31m\u202e")], {"F-1": "t\x07", "F-2": "u\x1b"})
    ).decode()
    assert all(c not in text for c in ("\x1b", "\x07", "\u202e"))


def test_every_burp_severity_word() -> None:
    assert [burp_severity(w) for w in ("High", "Medium", "Low", "Information", "x")] == [
        "high",
        "medium",
        "low",
        "info",
        "unknown",
    ]


def test_the_table_agrees_with_the_saved_lists_of_the_tools() -> None:
    names = DATA / "names"
    zap_rules = {
        line.split("\t")[0] for line in (names / "zap-rules.txt").read_text().splitlines() if line
    }
    nuclei_ids = set((names / "nuclei-ids.txt").read_text().split())
    burp_types = {line.split("_")[0] for line in (names / "burp-types.txt").read_text().split()}
    for row in load_default().rows:
        for member in row.members:
            if member.tool == "zap":
                assert member.tool_id in zap_rules, (row.id, member)
            elif member.tool == "nuclei":
                assert member.tool_id in nuclei_ids, (row.id, member)
            elif member.tool == "burp":
                assert member.tool_id[2:] in burp_types, (row.id, member)


# 9. texts


def test_the_hint_is_not_repeated_when_the_tool_was_named(tmp_path: Path) -> None:
    path = write(tmp_path / "x.txt", "hello")
    named = merge(f"nuclei={path}").info.files[0].skips[0].reason
    unnamed = merge(path).info.files[0].skips[0].reason
    assert "name the tool" not in named
    assert "name the tool first" in unnamed


# the cheaper points of the review


def test_an_old_perhaps_file_is_not_left_to_mislead(tmp_path: Path) -> None:
    scan = write(tmp_path / "n.jsonl", nuclei_line("a") + "\n")
    out = tmp_path / "out.jsonl"
    stale = Path(str(out) + ".perhaps.txt")
    stale.write_text("old")
    first = run_cli("merge", str(scan), "-o", str(out), "--no-memory")
    assert "older and belongs to another run" in first.stderr
    assert stale.exists()
    assert run_cli("merge", str(scan), "-o", str(out), "--no-memory", "--replace").returncode == 0
    assert not stale.exists()


def test_the_output_may_not_be_an_input_file(tmp_path: Path) -> None:
    scan = write(tmp_path / "n.jsonl", nuclei_line("a") + "\n")
    result = run_cli("merge", str(scan), "-o", str(scan), "--replace", "--no-memory")
    assert result.returncode == 2
    assert "one of the input files" in result.stderr
    assert "template-id" in scan.read_text()


def test_doubts_that_were_cut_off_are_named_on_the_screen(tmp_path: Path) -> None:
    lines = "\n".join(
        nuclei_line("cookies-without-secure", extracted=[], matched=f"shop.test:8443/p{i}")
        for i in range(30)
    )
    zap_text = zap_xml(
        [
            {
                "pluginid": "10011",
                "alert": "c",
                "instances": [{"uri": "https://shop.test:8443/", "param": "sid"}],
            }
        ]
    )
    result = run_cli(
        "merge",
        str(write(tmp_path / "n.jsonl", lines)),
        str(write(tmp_path / "z.xml", zap_text)),
        "-o",
        str(tmp_path / "o.jsonl"),
        "--no-memory",
    )
    assert "notes are in the output" in result.stdout


def test_a_clean_zap_json_without_sites_is_complete(tmp_path: Path) -> None:
    report = merge(write(tmp_path / "z.json", '{"@programName": "ZAP", "site": []}')).info.files[0]
    assert report.complete
    assert report.results == 0


def test_an_nmap_script_that_found_nothing_is_not_a_finding(tmp_path: Path) -> None:
    text = (
        '<nmaprun><host><address addr="192.0.2.7" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open"/>'
        '<script id="http-csrf" output="Couldn\'t find any CSRF vulnerabilities."/>'
        '<script id="x" output="No vulnerabilities found"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )
    states = {
        u.claim.tool_id: u.claim.state
        for f in merge(write(tmp_path / "m.xml", text)).outcome.findings
        for u in f.units
    }
    assert states["http-csrf"] == "not-found"
    assert states["x"] == "not-found"


@pytest.mark.parametrize("entry", ["https://shop.test", "shop.test:8443", "shop.test/path", "a b"])
def test_scope_entries_that_can_never_match_are_refused(entry: str) -> None:
    with pytest.raises(ScopeError):
        Scope.parse(entry + "\n")


def test_a_very_long_burp_location_is_not_parsed(tmp_path: Path) -> None:
    issue = burp_issue(0x00500200, "c", "/", "/" + "a " * 30000 + "[sid cookie]")
    result = merge(write(tmp_path / "b.xml", burp_xml([issue])))
    assert result.outcome.findings[0].units[0].claim.names == ()


def test_the_summary_names_the_ids_without_a_row(tmp_path: Path) -> None:
    zap_text = zap_xml(
        [{"pluginid": "55555", "alert": "x", "instances": [{"uri": "https://shop.test:8443/"}]}]
    )
    out = run_cli(
        "merge",
        str(write(tmp_path / "n.jsonl", nuclei_line("odd-template") + "\n")),
        str(write(tmp_path / "z.xml", zap_text)),
        "-o",
        "-",
        "--no-memory",
    )
    assert "nuclei odd-template" in out.stderr
    assert "zap 55555" in out.stderr


def test_the_readme_counts_the_rows_of_the_table() -> None:
    rows = load_default().rows
    seen = sum(1 for r in rows if r.source == "run")
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    expected = (
        f"The table has {len(rows)} rows. {seen} of them were seen joining two tools "
        f"in a real run, and {len(rows) - seen} stand on the lists and manuals"
    )
    assert expected in readme


def test_an_unlisted_variant_of_a_listed_id_is_a_doubt_and_a_named_one_is_no_row() -> None:
    other = claim("nuclei", "cookies-without-secure", names=("sid",))
    odd = claim("zap", "10011", variant="10011-2", names=("sid",))
    outcome = run(other, odd)
    assert not joined(outcome, other, odd)
    assert perhaps_between(outcome, other, odd)
    assert "10011-2" in outcome.perhaps[0].reason
    named = claim("zap", "10020", variant="10020-2", at="https://shop.test:8443/", names=())
    assert run(named).findings[0].row is None


def test_only_the_first_results_of_a_group_are_compared_with_a_result_that_misses_a_part(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(match_module, "MAX_EXAMINED", 5)
    complete = [
        claim("zap", "10011", at=f"https://shop.test:8443/p{i}", names=(f"c{i}",))
        for i in range(20)
    ]
    missing = claim("nuclei", "cookies-without-secure", at="https://shop.test:8443/", names=())
    outcome = run(*complete, missing)
    assert len(outcome.perhaps) == 5
    assert any("looked at the first 5" in n for n in outcome.notes)
