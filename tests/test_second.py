import json
from pathlib import Path

import pytest
from tests.support import DATA, merge, nuclei_line, write, zap_xml
from tests.test_match import claim, joined, run

from samefinding import match as match_module
from samefinding.fields import clean_name
from samefinding.limits import Limits
from samefinding.output import jsonl, sarif
from samefinding.place import parse_place
from samefinding.scope import Scope
from samefinding.table import load_default

NAMES = DATA / "names"
HEADERS = "http-missing-security-headers"
MARK = "9f8e7d6c5b4a"


# 1. a login form must not undo the joining of headers and cookies


@pytest.mark.parametrize(
    ("zap_id", "variant", "nuclei_id", "nuclei_variant", "names"),
    [
        ("10020", "10020-1", HEADERS, "x-frame-options", ()),
        ("10035", "10035-1", HEADERS, "strict-transport-security", ()),
        ("10011", "", "cookies-without-secure", "", ("sid",)),
        ("10010", "", "cookies-without-httponly", "", ("sid",)),
    ],
)
def test_get_post_and_no_method_are_one_finding_for_headers_and_cookies(
    zap_id: str, variant: str, nuclei_id: str, nuclei_variant: str, names: tuple[str, ...]
) -> None:
    at = "https://shop.test:8443/login"
    get = claim("zap", zap_id, variant=variant, at=at, names=names, method="GET")
    post = claim("zap", zap_id, variant=variant, at=at, names=names, method="POST")
    plain = claim("nuclei", nuclei_id, variant=nuclei_variant, at=at, names=names)
    outcome = run(get, post, plain)
    assert len(outcome.findings) == 1
    assert outcome.perhaps == []


def test_the_method_does_not_split_a_page_row_either() -> None:
    get = claim("zap", "10033", at="https://shop.test:8443/files/", method="GET")
    post = claim("zap", "10033", at="https://shop.test:8443/files/", method="POST")
    plain = claim("nuclei", "dir-listing", at="https://shop.test:8443/files/")
    assert len(run(get, post, plain).findings) == 1


def test_the_table_says_which_rows_keep_methods_and_queries_apart() -> None:
    by_place = {row.place: row.separate_by for row in load_default().rows}
    assert by_place["origin"] == ()
    assert by_place["cookie"] == ()
    assert by_place["url"] == ("query",)
    assert by_place["param"] == ("method", "query")


# 2. every variant of an id that a tool can report has a row or is named unknown


def test_every_variant_a_tool_can_report_has_a_row_or_is_named_unknown() -> None:
    table = load_default()
    data = json.loads((NAMES / "variants.json").read_text())
    in_table = {(m.tool, m.tool_id) for r in table.rows for m in r.members}
    checked = 0
    for tool in ("zap", "nuclei"):
        for tool_id, reported in data[tool].items():
            if (tool, tool_id) not in in_table:
                continue
            names = set(reported)
            named = {
                m.variant
                for r in table.rows
                for m in r.members
                if (m.tool, m.tool_id) == (tool, tool_id)
            } - {""}
            for variant in names:
                assert variant in named or (tool, tool_id, variant) in table.unknown, (
                    tool,
                    tool_id,
                    variant,
                )
                checked += 1
            assert named <= names, (tool, tool_id, named - names)
            assert not named & {v for t, i, v in table.unknown if (t, i) == (tool, tool_id)}
    assert checked > 80


def test_a_variant_that_is_in_no_list_is_a_doubt_for_every_id_of_one_row() -> None:
    table = load_default()
    for row in table.rows:
        for member in row.members:
            found = table.lookup(member.tool, member.tool_id, "unlisted-variant-99")
            several = (
                len(
                    {
                        r.id
                        for r in table.rows
                        for m in r.members
                        if (m.tool, m.tool_id) == (member.tool, member.tool_id)
                    }
                )
                > 1
            )
            if several:
                assert found is None, (row.id, member)
            else:
                assert found is not None, (row.id, member)
                assert found[1].strength == "perhaps"
                assert found[1].guess
                assert "unlisted-variant-99" in found[1].why


def test_command_injection_of_both_tools_is_joined_with_the_variants_the_tools_write() -> None:
    zap_one = claim("zap", "90020", at="https://shop.test:8443/ping?host=1", names=("host",))
    for matcher in ("id-output", "etc-passwd", "time-based", ""):
        other = claim(
            "nuclei",
            "unix-command-injection",
            variant=matcher,
            at="https://shop.test:8443/ping?host=1",
            names=("host",),
            kind="parameter",
        )
        assert joined(run(zap_one, other), zap_one, other), matcher


@pytest.mark.parametrize(
    ("tool", "tool_id", "variant"),
    [
        ("zap", "40014", "40014-1"),
        ("zap", "40014", "40014-3"),
        ("zap", "6", "6-1"),
        ("zap", "6", "6-4"),
        ("zap", "20019", "20019-3"),
        ("zap", "10019", "10019-1"),
        ("zap", "3", "3-2"),
    ],
)
def test_the_variants_that_mean_the_row_are_in_the_row(
    tool: str, tool_id: str, variant: str
) -> None:
    found = load_default().lookup(tool, tool_id, variant)
    assert found is not None
    assert found[1].strength == "same"


@pytest.mark.parametrize(
    ("tool", "tool_id", "variant"),
    [("zap", "40014", "40014-2"), ("zap", "10019", "10019-2"), ("zap", "3", "3-3")],
)
def test_the_variants_that_mean_something_else_are_in_no_row(
    tool: str, tool_id: str, variant: str
) -> None:
    assert load_default().lookup(tool, tool_id, variant) is None


ROW_WORDS = {
    "W-001": ("secure",),
    "W-002": ("httponly", "http only"),
    "W-003": ("samesite",),
    "W-004": ("strict-transport", "strict_transport", "strict transport"),
    "W-005": ("clickjack", "frame"),
    "W-006": ("content-type-options", "content_type_options", "content-type header"),
    "W-007": ("content-security", "content security", "csp"),
    "W-008": ("permissions",),
    "W-009": ("embedder", "cross-origin"),
    "W-010": ("opener", "cross-origin"),
    "W-036": ("resource", "cross-origin"),
    "W-011": ("directory", "dir-listing", "listing"),
    "W-012": ("env",),
    "W-013": ("sql",),
    "W-014": ("scripting", "xss"),
    "W-015": ("scripting", "xss"),
    "W-016": ("scripting", "dom"),
    "W-017": ("redirect",),
    "W-018": ("crlf", "header-injection"),
    "W-019": ("command", "os-command"),
    "W-020": ("traversal", "lfi", "path"),
    "W-021": ("template", "ssti"),
    "W-022": ("xml", "xxe"),
    "W-023": ("csrf", "request-forgery", "anti-csrf"),
    "W-025": ("javascript", "script"),
    "W-026": ("private-ip", "private ip"),
    "W-027": ("session",),
    "W-028": ("content-type", "content type"),
    "W-029": ("mixed",),
    "W-030": ("trace",),
    "W-031": ("robots",),
    "W-032": ("backup",),
    "W-033": ("powered",),
    "W-034": ("server",),
    "W-035": ("cross-domain",),
}


def test_every_member_of_a_row_has_the_kind_of_name_the_row_says() -> None:
    zap_names = dict(
        line.split("\t") for line in (NAMES / "zap-rules.txt").read_text().splitlines()
    )
    burp = {
        line.split("_")[0]: line.partition("_")[2]
        for line in (NAMES / "burp-types.txt").read_text().split()
    }
    for row in load_default().rows:
        words = ROW_WORDS[row.id]
        for member in row.members:
            if member.tool == "zap":
                text = (zap_names[member.tool_id] + " " + member.title).lower()
            elif member.tool == "burp":
                text = burp[member.tool_id[2:]]
            else:
                text = member.tool_id + " " + member.variant
            assert any(w in text.lower() for w in words), (row.id, member, text)


# 3. the values that were still in the output


def test_a_query_piece_without_a_name_is_not_shown() -> None:
    place = parse_place(f"https://shop.test/reset?{MARK}", Limits())
    assert MARK not in repr(place)
    assert place.text() == "https://shop.test/reset?(value without a name)"


def test_the_address_of_a_script_is_shown_as_origin_and_path() -> None:
    name = clean_name(f"https://user:{MARK}@cdn.test/a.js?{MARK}")
    assert name == "https://cdn.test/a.js"
    assert clean_name("not a url://") == ""


def test_neither_value_reaches_any_output(tmp_path: Path) -> None:
    nuclei_text = nuclei_line("odd", matched=f"https://shop.test:8443/reset?{MARK}")
    zap_text = zap_xml(
        [
            {
                "pluginid": "10017",
                "alert": "x",
                "instances": [
                    {
                        "uri": f"https://shop.test:8443/reset?{MARK}",
                        "param": f"https://user:{MARK}@cdn.test/a.js?{MARK}",
                    }
                ],
            }
        ]
    )
    result = merge(
        write(tmp_path / "n.jsonl", nuclei_text + "\n"), write(tmp_path / "z.xml", zap_text)
    )
    text = b"".join(jsonl(result.info, result.outcome.findings, result.outcome.perhaps)).decode()
    text += b"".join(sarif(result.info, result.outcome.findings, result.outcome.perhaps)).decode()
    assert MARK not in text
    assert "https://cdn.test/a.js" in text


# 6. changes that a user would see


def test_a_cve_join_needs_a_port_and_never_takes_a_service_line() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("nuclei", "CVE-2021-1234", at="shop.test", cves=cve, names=())
    b = claim("nmap", "x", at="https://shop.test", cves=cve, state="vulnerable", names=())
    assert not joined(run(a, b), a, b)
    service = claim("nmap", "service", at="https://shop.test:8443", cves=cve, names=())
    c = claim("nuclei", "CVE-2021-1234", at="https://shop.test:8443/x", cves=cve, names=())
    assert not joined(run(c, service), c, service)


def test_a_scope_of_one_version_of_addresses_does_not_take_the_other() -> None:
    scope = Scope.parse("192.0.2.0/24\n2001:db8::/32\n")
    assert scope.allows("192.0.2.9")
    assert scope.allows("2001:db8::7")
    assert not scope.allows("198.51.100.1")
    assert not scope.allows("2001:db9::1")
    only_four = Scope.parse("0.0.0.0/0\n")
    assert not only_four.allows("2001:db8::7")


def test_results_without_a_row_on_pages_with_other_queries_stay_apart() -> None:
    one = claim("zap", "99999", at="https://shop.test:8443/a?x=1", names=())
    two = claim("zap", "99999", at="https://shop.test:8443/a?x=2", names=())
    again = claim("zap", "99999", at="https://shop.test:8443/a?x=1", names=())
    outcome = run(one, two, again)
    assert len(outcome.findings) == 2
    assert joined(outcome, one, again)


def test_more_than_twenty_variants_of_one_place_are_named(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(match_module, "MAX_HEADS", 3)
    claims = [
        claim("zap", "40018", at=f"https://shop.test:8443/item?id=1&p={i}", names=("id",))
        for i in range(8)
    ]
    outcome = run(*claims)
    assert any("more than 3 variants" in n for n in outcome.notes)
    assert len(outcome.perhaps) == 3


def test_a_zap_get_result_whose_name_is_not_in_its_query_is_a_doubt() -> None:
    zap_claim = claim(
        "zap", "40018", at="https://shop.test:8443/item?other=1", names=("b_id",), method="GET"
    )
    nuclei_claim = claim(
        "nuclei",
        "sqli-error-based",
        at="https://shop.test:8443/item?other=1&b_id=2",
        names=("b_id",),
        kind="parameter",
    )
    outcome = run(zap_claim, nuclei_claim)
    assert not joined(outcome, zap_claim, nuclei_claim)
    assert outcome.perhaps
    assert "cookie or a parameter" in outcome.perhaps[0].reason


def test_a_row_about_the_origin_ignores_the_query_of_the_page() -> None:
    zap_claim = claim(
        "zap", "10020", variant="10020-1", at="https://shop.test:8443/a?x=1", names=()
    )
    other = claim("nuclei", HEADERS, variant="x-frame-options", at="https://shop.test:8443/a?x=2")
    assert joined(run(zap_claim, other), zap_claim, other)


def test_two_results_of_one_cve_without_any_port_are_not_joined() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("nuclei", "CVE-2021-1234", at="shop.test", cves=cve, names=())
    b = claim("nmap", "x", at="shop.test", cves=cve, state="vulnerable", names=())
    assert not joined(run(a, b), a, b)
