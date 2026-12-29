import json
from pathlib import Path

import pytest
from tests.support import DATA, merge, nuclei_line, write, zap_xml
from tests.test_cli import run as run_cli
from tests.test_match import claim, joined, run

from samefinding.fields import as_dict, as_list, as_str, clean_name
from samefinding.output import jsonl, sarif

HEADERS = "http-missing-security-headers"
WEAK = "does not say whether this is a cookie or a parameter"


def records(result: object) -> list[dict[str, object]]:
    text = b"".join(jsonl(result.info, result.outcome.findings, result.outcome.perhaps))  # type: ignore[attr-defined]  # reason: test helper
    return [as_dict(json.loads(line)) for line in text.splitlines()]


# 1. names that the tool did give


def test_two_scripts_of_one_page_keep_their_addresses_in_the_real_scan() -> None:
    files = [
        DATA / "sets" / "router" / n for n in ("nuclei.jsonl", "dast.jsonl", "zap.json", "nmap.xml")
    ]
    result = merge(*files)
    names = {
        as_str(as_dict(r["place"]).get("name"))
        for r in records(result)
        if r.get("type") == "finding" and as_str(r.get("title")).startswith("Script included")
    }
    assert names == {"https://cdn-one.test/a.js", "https://cdn-two.test/b.js"}


@pytest.mark.parametrize(
    ("name", "query"),
    [
        ("a[]", "a%5B%5D=1"),
        ("u[id]", "u%5Bid%5D=1"),
        ("first name", "first+name=1"),
        ("ctl00$txt", "ctl00%24txt=1"),
    ],
)
def test_names_with_brackets_spaces_and_dollars_keep_their_name_and_join(
    name: str, query: str
) -> None:
    at = f"https://shop.test:8443/p?{query}"
    zap_claim = claim("zap", "40018", at=at, names=(name,), method="GET")
    nuclei_claim = claim("nuclei", "sqli-error-based", at=at, names=(name,), kind="parameter")
    outcome = run(zap_claim, nuclei_claim)
    assert joined(outcome, zap_claim, nuclei_claim)
    assert outcome.findings[0].units[0].shown_name == name


def test_a_name_that_is_not_in_the_query_is_kept_and_marked_weak() -> None:
    first = claim("zap", "40018", at="https://shop.test:8443/p?x=1", names=("a",), method="GET")
    second = claim("zap", "40018", at="https://shop.test:8443/p?x=1", names=("b",), method="GET")
    outcome = run(first, second)
    assert sorted(u.shown_name or "" for f in outcome.findings for u in f.units) == ["a", "b"]
    assert all(WEAK in u.weak for f in outcome.findings for u in f.units)


def test_a_stored_xss_without_a_query_keeps_its_name() -> None:
    one = claim(
        "zap",
        "40014",
        variant="40014-1",
        at="https://shop.test:8443/comment",
        names=("body",),
        method="GET",
    )
    assert run(one).findings[0].units[0].shown_name == "body"


def test_the_address_of_a_script_is_never_weak() -> None:
    one = claim(
        "zap", "10017", at="https://shop.test:8443/", names=("https://cdn.test/a.js",), method="GET"
    )
    assert run(one).findings[0].units[0].weak == ""


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("//u:secret@cdn.test/a.js?k", "cdn.test/a.js"),
        ("/static/a.js?k", "/static/a.js"),
        ("/static/a.js;jsessionid=secret?k=v", "/static/a.js"),
    ],
)
def test_the_rare_forms_of_a_script_address_lose_their_values(raw: str, shown: str) -> None:
    assert clean_name(raw) == shown


def test_the_rare_forms_do_not_reach_the_output(tmp_path: Path) -> None:
    marked = "9f8e7d6c5b4a"
    zap_text = zap_xml(
        [
            {
                "pluginid": "10017",
                "alert": "x",
                "instances": [
                    {
                        "uri": "https://shop.test:8443/",
                        "param": f"//u:{marked}@cdn.test/a.js?{marked}",
                    }
                ],
            }
        ]
    )
    result = merge(write(tmp_path / "z.xml", zap_text))
    text = b"".join(jsonl(result.info, result.outcome.findings, [])).decode()
    text += b"".join(sarif(result.info, result.outcome.findings, [])).decode()
    assert marked not in text
    assert "cdn.test/a.js" in text


# 2. a variant without a row keeps the title of the tool


def finding_of(result: object) -> dict[str, object]:
    return next(r for r in records(result) if r["type"] == "finding")


def test_an_unknown_nuclei_matcher_is_no_header_of_the_table(tmp_path: Path) -> None:
    line = nuclei_line(HEADERS, matcher="x-brand-new-header", matched="https://shop.test:8443")
    result = merge(write(tmp_path / "n.jsonl", line + "\n"))
    finding = finding_of(result)
    assert finding["row"] is None
    assert "Strict-Transport" not in as_str(finding["title"])
    assert "x-brand-new-header" in as_str(finding["title"])
    notes = " ".join(as_str(n) for n in as_list(records(result)[0]["notes"]))
    assert "x-brand-new-header" in notes
    assert "not in the table" in notes
    assert (
        "Strict-Transport" not in b"".join(sarif(result.info, result.outcome.findings, [])).decode()
    )


def test_an_unknown_zap_variant_keeps_its_own_title_alone(tmp_path: Path) -> None:
    text = zap_xml(
        [
            {
                "pluginid": "10038",
                "alertRef": "10038-9",
                "alert": "CSP Something New",
                "instances": [{"uri": "https://shop.test:8443/"}],
            }
        ]
    )
    result = merge(write(tmp_path / "z.xml", text))
    finding = finding_of(result)
    assert finding["row"] is None
    assert finding["title"] == "CSP Something New"
    assert "10038-9" in " ".join(as_str(n) for n in as_list(records(result)[0]["notes"]))
    assert "CSP Something New" in b"".join(sarif(result.info, result.outcome.findings, [])).decode()


def test_an_older_report_whose_title_is_a_named_other_meaning_keeps_its_title(
    tmp_path: Path,
) -> None:
    text = zap_xml(
        [
            {
                "pluginid": "10035",
                "alert": "Strict-Transport-Security Disabled",
                "instances": [{"uri": "https://shop.test:8443/"}],
            }
        ]
    )
    finding = finding_of(merge(write(tmp_path / "z.xml", text)))
    assert finding["row"] is None
    assert finding["title"] == "Strict-Transport-Security Disabled"


def test_a_title_from_the_table_is_only_used_for_what_the_row_names(tmp_path: Path) -> None:
    text = zap_xml(
        [
            {
                "pluginid": "10035",
                "alertRef": "10035-1",
                "alert": "whatever ZAP calls it",
                "instances": [{"uri": "https://shop.test:8443/"}],
            }
        ]
    )
    finding = finding_of(merge(write(tmp_path / "z.xml", text)))
    assert finding["row"] == "W-004"
    assert finding["title"] == "Strict-Transport-Security header missing"


# the checks that the review named


def test_a_result_of_an_unknown_variant_is_marked_in_its_record(tmp_path: Path) -> None:
    text = zap_xml(
        [
            {
                "pluginid": "10038",
                "alertRef": "10038-9",
                "alert": "CSP Something New",
                "instances": [{"uri": "https://shop.test:8443/"}],
            }
        ]
    )
    result = merge(write(tmp_path / "z.xml", text))
    unit = as_dict(as_list(finding_of(result)["results"])[0])
    assert unit["not_in_table"] is True
    sure = merge(DATA / "zap.xml")
    assert all(
        "not_in_table" not in as_dict(r) for f in records(sure) for r in as_list(f.get("results"))
    )


def test_a_result_of_an_unknown_variant_is_in_the_list_of_ids_without_a_row(tmp_path: Path) -> None:
    text = zap_xml(
        [
            {
                "pluginid": "10038",
                "alertRef": "10038-9",
                "alert": "CSP Something New",
                "instances": [{"uri": "https://shop.test:8443/"}],
            }
        ]
    )
    result = merge(write(tmp_path / "z.xml", text))
    assert result.info.without_row == 1
    assert result.info.unmatched == [("zap", "10038", 1)]


def test_an_older_report_finds_the_other_meaning_by_the_title_of_the_unknown_entry(
    tmp_path: Path,
) -> None:
    title = 'Server Leaks its Webserver Application via "Server" HTTP Response Header Field'
    text = zap_xml(
        [{"pluginid": "10036", "alert": title, "instances": [{"uri": "https://shop.test:8443/"}]}]
    )
    result = merge(write(tmp_path / "z.xml", text))
    assert finding_of(result)["title"] == title
    assert not any("not in the table" in as_str(n) for n in as_list(records(result)[0]["notes"]))


def test_the_screen_names_the_notes(tmp_path: Path) -> None:
    line = nuclei_line(HEADERS, matcher="x-brand-new-header", matched="https://shop.test:8443")
    out = run_cli("merge", str(write(tmp_path / "n.jsonl", line + "\n")), "-o", "-", "--no-memory")
    assert "variants that are not in the table" in out.stderr
