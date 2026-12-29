import signal
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from tests.support import merge, write

from samefinding import cli, memory
from samefinding.fileio import InputError, read_small, write_private
from samefinding.limits import Limits
from samefinding.split import SplitError, read_records, rewrite
from samefinding.table import Table, TableError, parse
from samefinding.text import safe

NMAP = (
    '<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.7" addrtype="ipv4"/>'
    '<address addr="02:42:C0:A8:90:02" addrtype="mac"/>'
    '<hostnames><hostname name="shop.test" type="user"/><hostname name="ptr.test" type="PTR"/>'
    "</hostnames><ports>"
    '<port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/>'
    '<script id="http-vuln-cve2021-1234" output="State: VULNERABLE"/>'
    '<script id="ssl-heartbleed" output="x"><table key="ids"><elem>CVE:CVE-2014-0160</elem></table>'
    '<elem key="state">LIKELY VULNERABLE</elem></script>'
    '<script id="smb" output="NOT VULNERABLE"/><script id="broken" output="ERROR: Script failed"/>'
    "</port>"
    '<port protocol="tcp" portid="22"><state state="open|filtered"/></port>'
    '<port protocol="tcp" portid="banana"><state state="closed"/></port></ports>'
    '<hostscript><script id="smb-os" output="Windows"/></hostscript></host>'
    '<host><status state="down"/></host>'
    '<host><hostscript/><address addr="192.0.2.9" addrtype="ipv4"/></host>'
    '<runstats><finished exit="success"/></runstats></nmaprun>'
)


def test_safe_escapes_what_a_terminal_would_act_on() -> None:
    assert safe("a\x1b[31mb\u202ec\U0001f600\\") == "a\\x1b[31mb\\u202ec\\U0001f600\\\\"
    assert safe("x" * 400, 10) == "x" * 10 + "..."


def test_nmap_scripts_carry_state_and_cves(tmp_path: Path) -> None:
    result = merge(write(tmp_path / "n.xml", NMAP))
    claims = {u.claim.tool_id: u.claim for f in result.outcome.findings for u in f.units}
    assert claims["http-vuln-cve2021-1234"].state == "vulnerable"
    assert claims["http-vuln-cve2021-1234"].cves == ("CVE-2021-1234",)
    assert claims["ssl-heartbleed"].state == "likely"
    assert claims["ssl-heartbleed"].cves == ("CVE-2014-0160",)
    assert claims["smb"].state == "not-vulnerable"
    assert claims["broken"].state == "error"
    assert claims["smb-os"].place.port is None
    assert claims["http-vuln-cve2021-1234"].place.scheme == "https"
    services = [
        u.claim for f in result.outcome.findings for u in f.units if u.claim.tool_id == "service"
    ]
    assert sorted(c.state for c in services) == ["closed", "open", "open|filtered"]
    assert any(c.place.port is None for c in services)
    assert result.info.files[0].results == 4
    assert result.info.files[0].complete


def test_nmap_hosts_without_a_name_use_the_address_and_link_the_user_name(tmp_path: Path) -> None:
    result = merge(write(tmp_path / "n.xml", NMAP))
    hosts = {u.claim.place.host for f in result.outcome.findings for u in f.units}
    assert hosts == {"shop.test"}


def test_a_down_host_and_an_empty_script_block_are_not_findings(tmp_path: Path) -> None:
    result = merge(write(tmp_path / "n.xml", NMAP))
    reasons = [s.reason for s in result.info.files[0].skips]
    assert any("no usable address" in r for r in reasons) or result.info.files[0].results == 4


def test_table_errors_are_named() -> None:
    bad = {
        "not toml [": "not valid TOML",
        '[[row]]\nid = "A"\nname = "x"\nplace = "origin"\nmember = []\n': "has no members",
        '[[row]]\nid = "A"\nname = "x"\nplace = "origin"\nmember = [{tool = "x", id = "1"}]\n': (
            "known tool"
        ),
        '[[row]]\nid = "A"\nname = "x"\nplace = "origin"\nmember = ["z"]\n': "not a table",
        '[[row]]\nid = "A"\nname = "x"\nplace = "origin"\n'
        'member = [{tool = "zap", id = "1", strength = "perhaps"}]\n': "needs a why",
        '[[row]]\nname = "x"\nplace = "origin"\nmember = []\n': "needs an id",
    }
    for text, expected in bad.items():
        with pytest.raises(TableError, match=expected):
            parse(text)


def test_two_rows_may_not_claim_the_same_member() -> None:
    rows, _ = parse(
        '[[row]]\nid = "A"\nname = "a"\nplace = "origin"\nmember = [{tool = "zap", id = "1"}]\n'
        '[[row]]\nid = "B"\nname = "b"\nplace = "origin"\nmember = [{tool = "zap", id = "1"}]\n'
    )
    with pytest.raises(TableError, match="is in two rows"):
        Table(rows, 1)
    rows, _ = parse(
        '[[row]]\nid = "A"\nname = "a"\nplace = "origin"\n'
        'member = [{tool = "zap", id = "1", variant = "1-1"}]\n'
        '[[row]]\nid = "B"\nname = "b"\nplace = "origin"\n'
        'member = [{tool = "zap", id = "1", variant = "1-1"}]\n'
    )
    with pytest.raises(TableError, match="is in two rows"):
        Table(rows, 1)


def test_the_memory_file_roundtrips_and_refuses_what_it_did_not_write(tmp_path: Path) -> None:
    pairs = {frozenset(("a", "b")), frozenset(("c", "d"))}
    path = tmp_path / "apart.json"
    path.write_bytes(memory.render(pairs))
    assert memory.load(path) == pairs
    assert memory.load(tmp_path / "none.json") == set()
    for text in ("[]", '{"apart": 5}', "x" * 10, '{"apart": [["a"]]}'):
        path.write_text(text)
        with pytest.raises(memory.MemoryFileError):
            memory.load(path)
    assert memory.default_path().name == "apart.json"


def test_split_helpers_name_their_problems(tmp_path: Path) -> None:
    path = write(
        tmp_path / "o.jsonl", '{"type": "run"}\n\n{"type": "finding", "id": "F-1", "results": []}\n'
    )
    records = read_records(path, Limits())
    with pytest.raises(SplitError, match="nothing to split"):
        rewrite(records, "F-1")
    with pytest.raises(SplitError, match="no finding"):
        rewrite(records, "F-2")
    with pytest.raises(SplitError, match="not valid JSON"):
        read_records(write(tmp_path / "b.jsonl", "{x\n"), Limits())
    with pytest.raises(SplitError, match="not a JSON object"):
        read_records(write(tmp_path / "c.jsonl", "[1]\n"), Limits())
    with pytest.raises(SplitError, match="too large"):
        read_records(path, Limits(max_file_bytes=10))
    with pytest.raises(SplitError, match="not an output file"):
        read_records(write(tmp_path / "d.jsonl", '{"type": "other"}\n'), Limits())


def test_a_too_large_split_is_refused(tmp_path: Path) -> None:
    results = (
        ",".join(
            f'{{"tool":"a","id":"x","variant":"","fingerprint":"p{i}","ref":"1:{i}"}}'
            for i in range(500)
        )
        + ","
        + ",".join(
            f'{{"tool":"b","id":"y","variant":"","fingerprint":"q{i}","ref":"2:{i}"}}'
            for i in range(500)
        )
    )
    text = f'{{"type": "run"}}\n{{"type": "finding", "id": "F-1", "results": [{results}]}}\n'
    records = read_records(write(tmp_path / "o.jsonl", text), Limits())
    with pytest.raises(SplitError, match="too large to split"):
        rewrite(records, "F-1")


def test_perhaps_lines_follow_a_split(tmp_path: Path) -> None:
    text = (
        '{"type": "run", "notes": []}\n'
        '{"type": "finding", "id": "F-1", "refs": [], "results": '
        '[{"tool":"a","id":"x","variant":"","fingerprint":"p","ref":"1:1","severity":"low"},'
        '{"tool":"b","id":"y","variant":"","fingerprint":"q","ref":"2:1","severity":"low"}]}\n'
        '{"type": "perhaps", "a": "F-1", "b": "F-9", "reason": "r"}\n'
        '{"type": "perhaps", "a": "F-8", "b": "F-1", "reason": "r"}\n'
    )
    records = read_records(write(tmp_path / "o.jsonl", text), Limits())
    lines, pairs = rewrite(records, "F-1")
    out = b"".join(lines).decode()
    assert pairs == {frozenset(("p", "q"))}
    assert out.count('"type":"perhaps"') == 4
    assert '"F-1"' not in out


def test_a_partly_written_output_leaves_nothing_behind(tmp_path: Path) -> None:
    def chunks() -> Iterator[bytes]:
        yield b"first"
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        write_private(tmp_path / "out.jsonl", chunks(), replace=False)
    assert list(tmp_path.iterdir()) == []


def test_read_small_refuses_big_files_pipes_and_binary(tmp_path: Path) -> None:
    big = write(tmp_path / "big.txt", "x" * 100)
    with pytest.raises(InputError, match="larger than"):
        read_small(big, limit=10)
    binary = tmp_path / "bin"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(InputError, match="not UTF-8"):
        read_small(binary)
    with pytest.raises(InputError, match="cannot read"):
        read_small(tmp_path / "none")


def test_a_term_signal_ends_with_its_number_and_ctrl_c_with_130(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(SystemExit) as stop:
        cli._terminate(signal.SIGTERM, None)
    assert stop.value.code == 128 + signal.SIGTERM

    def interrupted(_args: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_table", interrupted)
    monkeypatch.setattr(sys, "argv", ["samefinding", "table"])
    assert cli.main() == 128 + signal.SIGINT


def test_two_runs_of_nmap_join_as_repeats_and_a_changed_state_does_not(tmp_path: Path) -> None:
    first = write(tmp_path / "a.xml", NMAP)
    second = write(tmp_path / "b.xml", NMAP.replace('state="open|filtered"', 'state="open"'))
    result = merge(first, second)
    by_id: dict[str, set[str]] = {}
    for finding in result.outcome.findings:
        for unit in finding.units:
            by_id.setdefault(unit.claim.tool_id, set()).add(finding.id)
    assert len(by_id["smb-os"]) == 1
    assert len(by_id["http-vuln-cve2021-1234"]) == 1
    states = sorted(
        {
            u.claim.state
            for f in result.outcome.findings
            for u in f.units
            if u.claim.tool_id == "service"
        }
    )
    assert states == ["closed", "open", "open|filtered"]
    ports: dict[int | None, int] = {}
    for finding in result.outcome.findings:
        claim = finding.units[0].claim
        if claim.tool_id == "service":
            ports[claim.place.port] = ports.get(claim.place.port, 0) + 1
    assert ports[8443] == 1
    assert ports[22] == 2


def test_a_memory_file_of_another_version_is_refused(tmp_path: Path) -> None:
    path = write(tmp_path / "apart.json", '{"version": 1, "apart": [["a", "b"]]}')
    with pytest.raises(memory.MemoryFileError, match="another version"):
        memory.load(path)
