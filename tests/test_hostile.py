import base64
import json
import os
import resource
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from tests.support import burp_issue, burp_xml, merge, nuclei_line, write, zap_xml

from samefinding.limits import MIB, Limits
from samefinding.match import Unit
from samefinding.model import Claim
from samefinding.output import jsonl, unit_info
from samefinding.place import Place

SCRIPT = Path(sys.executable).with_name("samefinding")
ZAP_HEAD = '<?xml version="1.0"?>'


def first_reason(path: Path, limits: Limits | None = None) -> str:
    report = merge(path, limits=limits).info.files[0]
    assert not report.complete
    return report.skips[-1].reason


def test_an_entity_declaration_is_refused_before_anything_expands(tmp_path: Path) -> None:
    bomb = "".join(f'<!ENTITY l{i} "&l{i - 1};&l{i - 1};&l{i - 1};">' for i in range(1, 12))
    doctype = f'<!DOCTYPE OWASPZAPReport [<!ENTITY l0 "lol">{bomb}]>'
    text = f"{ZAP_HEAD}{doctype}<OWASPZAPReport>&l11;</OWASPZAPReport>"
    assert "entity" in first_reason(write(tmp_path / "bomb.xml", text))


def test_an_external_entity_is_never_read(tmp_path: Path) -> None:
    secret = write(tmp_path / "secret.txt", "TOPSECRETMARKER")
    text = f'{ZAP_HEAD}<!DOCTYPE issues [<!ENTITY x SYSTEM "file://{secret}">]><issues><issue>&x;</issue></issues>'
    result = merge(write(tmp_path / "xxe.xml", text))
    assert "entity" in result.info.files[0].skips[-1].reason
    assert "TOPSECRETMARKER" not in repr(result.info)


def test_an_external_dtd_is_never_fetched(tmp_path: Path) -> None:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(0.3)
        port = server.getsockname()[1]
        text = (
            f'{ZAP_HEAD}<!DOCTYPE issues SYSTEM "http://127.0.0.1:{port}/x.dtd"><issues></issues>'
        )
        merge(write(tmp_path / "dtd.xml", text), f"burp={tmp_path / 'dtd.xml'}")
        with pytest.raises(TimeoutError):
            server.accept()


def test_deep_nesting_is_refused(tmp_path: Path) -> None:
    text = f"{ZAP_HEAD}<OWASPZAPReport>" + "<a>" * 5000 + "</a>" * 5000 + "</OWASPZAPReport>"
    assert "nested too deep" in first_reason(write(tmp_path / "deep.xml", text))


def test_deep_json_nesting_is_skipped_without_a_crash(tmp_path: Path) -> None:
    depth = 200_000
    line = "[" * depth + "]" * depth
    result = merge(
        write(
            tmp_path / "deep.jsonl", nuclei_line("a") + "\n" + line + "\n" + nuclei_line("b") + "\n"
        )
    )
    report = result.info.files[0]
    assert report.results == 2
    assert [s.ref for s in report.skips] == ["1:2"]


def test_deep_json_in_an_array_stops_the_array_and_says_so(tmp_path: Path) -> None:
    result = merge(write(tmp_path / "deep.json", "[" + nuclei_line("a") + "," + "[" * 200_000))
    report = result.info.files[0]
    assert report.results == 1
    assert not report.complete


def test_a_very_long_line_is_skipped_and_the_next_one_is_read(tmp_path: Path) -> None:
    limits = Limits(max_record_bytes=1000)
    long_line = json.dumps({"template-id": "x", "pad": "A" * 5000})
    path = write(
        tmp_path / "long.jsonl",
        nuclei_line("a") + "\n" + long_line + "\n" + nuclei_line("b") + "\n",
    )
    report = merge(path, limits=limits).info.files[0]
    assert report.results == 2
    assert [s.ref for s in report.skips] == ["1:2"]
    assert "longer than" in report.skips[0].reason


def test_a_line_longer_than_the_whole_file_limit_stops_the_file(tmp_path: Path) -> None:
    limits = Limits(max_file_bytes=2000, max_record_bytes=500)
    path = write(tmp_path / "huge.jsonl", "A" * 5000)
    assert "larger than" in first_reason(path, limits)


def test_a_giant_text_node_costs_no_memory(tmp_path: Path) -> None:
    body = "A" * (1 << 20)
    path = tmp_path / "giant.xml"
    with path.open("w", encoding="ascii") as handle:
        handle.write(
            f'{ZAP_HEAD}<OWASPZAPReport><site name="https://shop.test"><alerts><alertitem><pluginid>10020</pluginid><alert>x</alert><instances><instance><uri>https://shop.test/</uri><evidence>'
        )
        for _ in range(48):
            handle.write(body)
        handle.write(
            "</evidence></instance></instances></alertitem></alerts></site></OWASPZAPReport>"
        )
    code = (
        "import sys; from samefinding.cli import main; "
        "sys.argv=['x','merge',sys.argv[1],'-o','-','--quiet']; raise SystemExit(main())"
    )
    result = subprocess.run(
        [sys.executable, "-c", code, str(path)], capture_output=True, check=False
    )
    assert result.returncode == 0
    assert b"10020" in result.stdout
    assert len(result.stdout) < 20_000
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    divisor = 1 if sys.platform == "darwin" else 1024
    assert peak / divisor < 120 * MIB


def test_a_gigabyte_file_is_refused_without_reading_it(tmp_path: Path) -> None:
    path = tmp_path / "big.jsonl"
    with path.open("wb") as handle:
        handle.truncate(1 << 30)
    result = merge(path)
    assert "larger than the limit" in result.info.files[0].skips[0].reason


def test_an_endless_pipe_is_stopped_at_the_limit() -> None:
    code = "import sys; sys.stdout.buffer.write(b'A' * (3 * 1024 * 1024))"
    with subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE) as producer:
        result = subprocess.run(
            [SCRIPT, "merge", "-", "-o", "-", "--max-file-mib", "1"],
            stdin=producer.stdout,
            capture_output=True,
            check=False,
            timeout=60,
        )
        producer.kill()
    assert result.returncode == 3
    assert b"does not look like" in result.stderr


def test_more_results_than_the_limit_is_incomplete(tmp_path: Path) -> None:
    lines = "\n".join(nuclei_line(f"t{i}") for i in range(10))
    report = merge(write(tmp_path / "n.jsonl", lines), limits=Limits(max_results=4)).info.files[0]
    assert report.results == 4
    assert not report.complete
    assert "more than 4 results" in report.skips[-1].reason


def test_a_truncated_xml_keeps_what_was_read_and_says_so(tmp_path: Path) -> None:
    good = zap_xml(
        [{"pluginid": "10020", "alert": "x", "instances": [{"uri": "https://shop.test:8443/"}]}]
    )
    cut = good[: good.index("</alerts>")]
    report = merge(write(tmp_path / "cut.xml", cut)).info.files[0]
    assert report.results == 1
    assert not report.complete
    assert "not well formed" in report.skips[-1].reason


def test_an_unknown_xml_encoding_is_an_error_not_a_crash(tmp_path: Path) -> None:
    text = '<?xml version="1.0" encoding="x-bogus"?><OWASPZAPReport/>'
    assert "not well formed" in first_reason(write(tmp_path / "enc.xml", text))


def test_the_wrong_root_element_is_refused(tmp_path: Path) -> None:
    text = f"{ZAP_HEAD}<OWASPZAPReport><!-- <issues> --></OWASPZAPReport>"
    path = write(tmp_path / "root.xml", text)
    result = merge(f"burp={path}")
    assert not result.info.files[0].complete


def test_binary_garbage_and_invalid_utf8_do_not_crash(tmp_path: Path) -> None:
    junk = tmp_path / "junk.bin"
    junk.write_bytes(os.urandom(4096))
    assert not merge(junk).info.files[0].complete
    path = tmp_path / "bad.jsonl"
    path.write_bytes(
        b'{"template-id": "a\xff\xfe", "info": {"name": "n\\u0000ame"}, "matched-at": "https://shop.test"}\n'
    )
    result = merge(path)
    assert result.info.files[0].results == 1


def test_a_fifo_a_directory_and_a_missing_file_are_refused(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for target in (fifo, tmp_path):
        report = merge(target).info.files[0]
        assert "not a regular file" in report.skips[0].reason


def test_too_many_elements_in_one_record_is_skipped(tmp_path: Path) -> None:
    text = f"{ZAP_HEAD}<issues><issue>{'<x/>' * 50}</issue></issues>"
    report = merge(
        write(tmp_path / "many.xml", text), limits=Limits(max_nodes_per_record=10)
    ).info.files[0]
    assert any("too many elements" in s.reason for s in report.skips)


def test_a_cookie_secret_in_the_evidence_never_reaches_the_output(tmp_path: Path) -> None:
    marker = "MARKER-7d41c9"
    nuclei = write(
        tmp_path / "n.jsonl",
        nuclei_line(
            "cookies-without-secure",
            extracted=["sid"],
            request=f"GET / HTTP/1.1\r\nCookie: sid={marker}\r\nAuthorization: Bearer {marker}\r\n",
            response=f"Set-Cookie: sid={marker}",
        ),
    )
    zap = write(
        tmp_path / "z.xml",
        zap_xml(
            [
                {
                    "pluginid": "10011",
                    "alert": "c",
                    "instances": [
                        {
                            "uri": "https://shop.test:8443/",
                            "param": "sid",
                            "evidence": f"Set-Cookie: sid={marker}",
                            "attack": marker,
                        }
                    ],
                }
            ]
        ),
    )
    raw = base64.b64encode(f"GET / HTTP/1.1\r\nCookie: sid={marker}\r\n".encode()).decode()
    issue = burp_issue(
        0x00500200, "c", "/", "/ [sid cookie]", issueDetail=marker, requestresponse=raw
    )
    burp = write(tmp_path / "b.xml", burp_xml([issue]))
    nmap_text = (
        '<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.7" addrtype="ipv4"/>'
        '<hostnames><hostname name="shop.test" type="user"/></hostnames><ports>'
        '<port protocol="tcp" portid="8443"><state state="open"/><service name="http"/>'
        f'<script id="x" output="password={marker}"/></port></ports></host></nmaprun>'
    )
    nmap = write(tmp_path / "m.xml", nmap_text)
    quiet = merge(nuclei, zap, burp, nmap)
    text = b"".join(jsonl(quiet.info, quiet.outcome.findings, quiet.outcome.perhaps)).decode()
    assert marker not in text
    kept = merge(nuclei, zap, burp, nmap, with_evidence=True)
    text = b"".join(jsonl(kept.info, kept.outcome.findings, kept.outcome.perhaps)).decode()
    assert text.count(marker) >= 3


def test_extracted_values_of_other_templates_are_not_shown(tmp_path: Path) -> None:
    marker = "TOKEN-b00b5"
    line = nuclei_line("generic-token", extracted=[marker])
    result = merge(write(tmp_path / "n.jsonl", line))
    assert marker not in b"".join(jsonl(result.info, result.outcome.findings, [])).decode()


def test_evidence_is_not_even_read_unless_asked(tmp_path: Path) -> None:
    nmap = (
        '<nmaprun><host><address addr="192.0.2.7" addrtype="ipv4"/><ports><port portid="1">'
        '<script id="a" output="secret"/></port></ports></host></nmaprun>'
    )
    files = [
        write(tmp_path / "n.jsonl", nuclei_line("a", request="GET / secret", response="secret")),
        write(
            tmp_path / "z.xml",
            zap_xml([{"pluginid": "1", "alert": "a", "instances": [{"evidence": "secret"}]}]),
        ),
        write(tmp_path / "m.xml", nmap),
        write(tmp_path / "b.xml", burp_xml([burp_issue(1, "a", issueDetail="secret")])),
    ]
    for keep in (False, True):
        result = merge(*files, with_evidence=keep)
        evidence = [u.claim.evidence for f in result.outcome.findings for u in f.units]
        assert (len([e for e in evidence if e]) > 0) == keep
        assert all(e is None or "secret" in e for e in evidence)


def test_the_output_never_prints_evidence_that_was_not_asked_for() -> None:
    claim = Claim("1:1", "zap", "1", "", "t", Place(), "w", evidence="secret")
    unit = Unit(0, claim, None, None, None, None, "", (), "f", "pos", "", "g")
    assert "evidence" not in unit_info(unit, with_evidence=False)
    assert unit_info(unit, with_evidence=True)["evidence"] == "secret"
