import json
from pathlib import Path

from tests.support import DATA, burp_issue, burp_xml, merge, nuclei_line, write, zap_xml

from samefinding.model import Claim


def claims(result_files: list[Path | str]) -> list[Claim]:
    result = merge(*result_files)
    unique = {id(u.claim): u.claim for f in result.outcome.findings for u in f.units}
    return list(unique.values())


def test_nuclei_lines_and_array_hold_the_same_results() -> None:
    lines = merge(DATA / "nuclei.jsonl")
    array = merge(DATA / "nuclei-array.json")
    assert lines.info.files[0].results == array.info.files[0].results == 17
    assert {f.key for f in lines.outcome.findings} == {f.key for f in array.outcome.findings}


def test_zap_xml_and_json_hold_the_same_results() -> None:
    xml = merge(DATA / "zap.xml")
    js = merge(DATA / "zap.json")
    assert xml.info.files[0].results == js.info.files[0].results == 71
    assert {f.key for f in xml.outcome.findings} == {f.key for f in js.outcome.findings}


def test_every_result_of_the_real_files_is_found_back_by_number() -> None:
    files = [DATA / n for n in ("nuclei.jsonl", "nuclei-dast.jsonl", "zap.xml", "nmap.xml")]
    result = merge(*files)
    expected = {
        f"{i}:{n}" for i, f in enumerate(result.info.files, 1) for n in range(1, f.results + 1)
    }
    assert {u.claim.ref for f in result.outcome.findings for u in f.units} >= expected - {
        r for o in result.info.outside for r in o.refs
    }
    assert result.info.files[2].results == 71


def test_nuclei_keeps_the_matcher_name_of_a_template_that_reports_several_things() -> None:
    found = [
        c for c in claims([DATA / "nuclei.jsonl"]) if c.tool_id == "http-missing-security-headers"
    ]
    assert len(found) == 10
    assert len({c.variant for c in found}) == 10


def test_nuclei_cookie_names_come_from_the_extracted_results() -> None:
    found = [c for c in claims([DATA / "nuclei.jsonl"]) if c.tool_id == "cookies-without-secure"]
    assert [c.names for c in found] == [("sid", "prefs")]
    assert found[0].place.scheme is None
    assert found[0].place.port == 8443


def test_nuclei_dast_names_the_fuzzed_parameter() -> None:
    found = {c.tool_id: c for c in claims([DATA / "nuclei-dast.jsonl"])}
    assert found["sqli-error-based"].names == ("id",)
    assert found["sqli-error-based"].name_kind == "parameter"
    assert found["sqli-error-based"].place.path == "/item"


def test_zap_variant_is_the_alert_reference() -> None:
    found = {c.title: c for c in claims([DATA / "zap.xml"])}
    assert found["Cross-Origin-Embedder-Policy Header Missing or Invalid"].variant == "90004-2"
    assert found["Cross Site Scripting (Reflected)"].variant == ""


def test_zap_alert_without_instances_is_one_result(tmp_path: Path) -> None:
    path = write(
        tmp_path / "z.xml", zap_xml([{"pluginid": "10020", "alert": "x", "instances": []}])
    )
    result = merge(path)
    assert result.info.files[0].results == 1
    assert result.outcome.findings[0].units[0].claim.place.host == "shop.test"


def test_nmap_ports_and_scripts_are_results() -> None:
    result = merge(DATA / "nmap.xml")
    assert result.info.files[0].results == 1
    ids = sorted(u.claim.tool_id for f in result.outcome.findings for u in f.units)
    assert "service" in ids
    assert "http-csrf" in ids
    assert all(u.claim.place.host == "shop.test" for f in result.outcome.findings for u in f.units)


def test_burp_public_sample_is_read_with_its_dtd() -> None:
    result = merge(DATA / "burp-public-sample.xml")
    claim = result.outcome.findings[0].units[0].claim
    assert (claim.tool_id, claim.place.host, claim.severity) == (
        "0x00700100",
        "example.com",
        "info",
    )
    assert result.info.files[0].complete


def test_burp_type_may_be_written_in_hex(tmp_path: Path) -> None:
    issue = burp_issue(0, "x")
    issue["type"] = "0x00500200"
    path = write(tmp_path / "b.xml", burp_xml([issue]))
    assert claims([path])[0].tool_id == "0x00500200"


def test_burp_location_gives_cookie_and_parameter_names(tmp_path: Path) -> None:
    issues = [
        burp_issue(0x00500200, "c", "/", "/ [sid cookie]"),
        burp_issue(0x00200300, "x", "/search", "/search [q parameter]"),
        burp_issue(0x00100200, "s", "/item", "/item [Referer header]"),
    ]
    found = claims([write(tmp_path / "b.xml", burp_xml(issues))])
    kinds = {c.tool_id: (c.names, c.name_kind) for c in found}
    assert kinds["0x00500200"] == (("sid",), "cookie")
    assert kinds["0x00200300"] == (("q",), "parameter")
    assert kinds["0x00100200"] == (("Referer",), "other")


def test_burp_issue_without_a_type_is_reported_not_dropped(tmp_path: Path) -> None:
    issue = burp_issue(1, "x")
    issue["type"] = "banana"
    result = merge(write(tmp_path / "b.xml", burp_xml([issue])))
    assert result.info.files[0].skips
    assert not result.info.files[0].complete


def test_ignored_results_do_not_make_the_run_incomplete(tmp_path: Path) -> None:
    line = nuclei_line("x", matcher_status=False)
    result = merge(write(tmp_path / "n.jsonl", line + "\n"))
    assert result.info.files[0].complete
    assert [s.fatal for s in result.info.files[0].skips] == [False]


def test_a_file_that_is_no_known_format_is_named(tmp_path: Path) -> None:
    result = merge(write(tmp_path / "x.txt", "hello"))
    assert not result.info.files[0].complete
    assert "does not look like" in result.info.files[0].skips[0].reason


def test_a_tool_hint_that_does_not_fit_is_refused() -> None:
    result = merge(f"burp={DATA / 'nuclei.jsonl'}")
    assert not result.info.files[0].complete
    assert "does not look like as burp" in result.info.files[0].skips[0].reason or (
        "burp" in result.info.files[0].skips[0].reason
    )


def test_a_missing_file_is_named() -> None:
    result = merge("/nonexistent/none.jsonl")
    assert "cannot open" in result.info.files[0].skips[0].reason


def test_invalid_lines_are_skipped_with_their_number(tmp_path: Path) -> None:
    lines = [nuclei_line("a"), "{not json", "[1]", json.dumps({"no": "id"}), "", nuclei_line("b")]
    result = merge(write(tmp_path / "n.jsonl", "\n".join(lines) + "\n"))
    report = result.info.files[0]
    assert report.results == 2
    assert [s.ref for s in report.skips] == ["1:2", "1:3", "1:4"]
    assert not report.complete


def test_nuclei_array_edges(tmp_path: Path) -> None:
    text = "[" + nuclei_line("a") + ", 5, " + nuclei_line("b") + "]"
    report = merge(write(tmp_path / "a.json", text)).info.files[0]
    assert (report.results, [s.ref for s in report.skips]) == (2, ["1:2"])
    assert not merge(write(tmp_path / "b.json", "[" + nuclei_line("a"))).info.files[0].complete
    assert (
        not merge(write(tmp_path / "c.json", "[" + nuclei_line("a") + ", {oops"))
        .info.files[0]
        .complete
    )
    assert merge(write(tmp_path / "d.json", "[]")).info.files[0].complete


def test_zap_json_without_sites_is_refused(tmp_path: Path) -> None:
    result = merge(write(tmp_path / "z.json", '{"@programName": "ZAP"}'))
    assert not result.info.files[0].complete


def test_zap_json_alert_without_instance_is_one_result(tmp_path: Path) -> None:
    text = json.dumps(
        {
            "@programName": "ZAP",
            "site": [
                {
                    "@name": "https://shop.test:8443",
                    "alerts": [{"pluginid": "1", "alert": "a", "riskcode": "3"}],
                }
            ],
        }
    )
    result = merge(write(tmp_path / "z.json", text))
    assert result.info.files[0].results == 1
    assert result.outcome.findings[0].severity == "high"


def test_severity_words_are_normalised(tmp_path: Path) -> None:
    lines = "\n".join(nuclei_line("a", severity=s) for s in ("HIGH", "banana", "critical"))
    found = claims([write(tmp_path / "n.jsonl", lines)])
    assert sorted(c.severity for c in found) == ["critical", "high", "unknown"]
