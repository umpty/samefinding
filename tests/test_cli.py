import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest
from tests.support import DATA, nuclei_line, write

from samefinding import cli, pipeline
from samefinding.fields import as_dict, as_list, as_str
from samefinding.match import Outcome

SCRIPT = Path(sys.executable).with_name("samefinding")
ROW = '[[row]]\nid = "{id}"\nname = "x"\nplace = "origin"\nmember = [{{tool = "zap", id = "1"}}]\n'
REAL = [str(DATA / n) for n in ("nuclei.jsonl", "nuclei-dast.jsonl", "zap.xml", "nmap.xml")]


def run(
    *args: str, env: dict[str, str] | None = None, stdin: bytes | None = None
) -> subprocess.CompletedProcess[str]:
    full_env = {**os.environ, **(env or {})}
    return subprocess.run(
        [SCRIPT, *args],
        capture_output=True,
        text=True,
        check=False,
        env=full_env,
        input=stdin.decode("latin-1") if stdin is not None else None,
        timeout=120,
    )


def records(path: Path) -> list[dict[str, object]]:
    return [as_dict(json.loads(line)) for line in path.read_text().splitlines()]


def strings(record: dict[str, object], key: str) -> list[str]:
    return [as_str(item) for item in as_list(record.get(key))]


def number(record: dict[str, object], key: str) -> int:
    value = record.get(key)
    assert isinstance(value, int)
    return value


def test_prints_version_and_help() -> None:
    assert run("--version").stdout == f"{version('samefinding')}\n"
    help_text = run("--help").stdout
    assert "exit codes" in help_text
    assert "example: samefinding merge" in help_text
    assert "merge" in run("merge", "--help").stdout


def test_wrong_usage_exits_two_with_the_usage_line() -> None:
    for args in ([], ["merge"], ["merge", "x"], ["merge", "x", "-o", "y", "--unknown"], ["bogus"]):
        result = run(*args)
        assert result.returncode == 2, args
        assert "usage: samefinding" in result.stderr


def test_options_are_never_matched_by_prefix() -> None:
    assert run("merge", "x", "-o", "y", "--with-evid").returncode == 2


def test_merge_writes_findings_and_prints_the_joined_ones(tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    result = run("merge", *REAL, "-o", str(out), "--no-memory")
    assert result.returncode == 0, result.stderr
    first = result.stdout.splitlines()[0]
    assert first.startswith("96 results from 4 files,")
    assert "same because: table row W-001" in result.stdout
    lines = records(out)
    assert lines[0]["type"] == "run"
    assert {r["type"] for r in lines} <= {"run", "finding", "perhaps", "outside_scope", "skipped"}
    assert lines[0]["results"] == 96


def test_every_result_of_the_input_is_in_the_output_by_number(tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    run("merge", *REAL, "-o", str(out), "--no-memory")
    lines = records(out)
    refs = {ref for r in lines if r["type"] == "finding" for ref in strings(r, "refs")}
    for file_number, report in enumerate(as_list(lines[0]["files"]), 1):
        for index in range(1, number(as_dict(report), "results") + 1):
            assert f"{file_number}:{index}" in refs, (file_number, index)


def test_output_is_refused_when_it_exists_and_replaced_on_request(tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    assert run("merge", *REAL, "-o", str(out), "--no-memory").returncode == 0
    again = run("merge", *REAL, "-o", str(out), "--no-memory")
    assert again.returncode == 1
    assert "use --replace" in again.stderr
    assert run("merge", *REAL, "-o", str(out), "--no-memory", "--replace").returncode == 0
    assert not list(tmp_path.glob(".*.part"))


def test_standard_output_gets_json_and_the_summary_goes_to_stderr() -> None:
    result = run("merge", *REAL, "-o", "-", "--no-memory")
    assert result.returncode == 0
    assert json.loads(result.stdout.splitlines()[0])["type"] == "run"
    assert "findings" in result.stderr.splitlines()[0]


def test_reads_standard_input() -> None:
    line = nuclei_line("cookies-without-secure", extracted=["sid"])
    result = run("merge", "-", "-o", "-", "--no-memory", stdin=line.encode())
    assert result.returncode == 0
    assert '"results":1' in result.stdout.splitlines()[0]


def test_an_unreadable_file_makes_the_run_incomplete_with_exit_three(tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    result = run(
        "merge", REAL[0], str(tmp_path / "missing.xml"), "-o", str(out), "--no-memory", "--quiet"
    )
    assert result.returncode == 3
    assert "missing.xml" in result.stderr
    assert "incomplete" in result.stderr
    assert result.stdout == ""
    assert any(r["type"] == "skipped" for r in records(out))


def test_a_skipped_line_is_named_with_its_number(tmp_path: Path) -> None:
    path = write(tmp_path / "n.jsonl", nuclei_line("a") + "\n{broken\n")
    good = write(tmp_path / "g.jsonl", nuclei_line("a") + "\n")
    out = tmp_path / "out.jsonl"
    result = run("merge", str(path), str(good), "-o", str(out), "--no-memory")
    assert result.returncode == 3
    assert "(result 1:2)" in result.stderr
    files = as_list(records(out)[0]["files"])
    assert [as_dict(f)["complete"] for f in files] == [False, True]
    assert [as_dict(f)["skipped"] for f in files] == [1, 0]


def test_perhaps_pairs_are_written_to_a_text_file(tmp_path: Path) -> None:
    nuclei = write(
        tmp_path / "n.jsonl",
        nuclei_line("cookies-without-secure", extracted=[], matched="shop.test:8443") + "\n",
    )
    zap = write(
        tmp_path / "z.json",
        json.dumps(
            {
                "@programName": "ZAP",
                "site": [
                    {
                        "@name": "https://shop.test:8443",
                        "alerts": [
                            {
                                "pluginid": "10011",
                                "alert": "c",
                                "riskcode": "1",
                                "instances": [{"uri": "https://shop.test:8443/", "param": "sid"}],
                            }
                        ],
                    }
                ],
            }
        ),
    )
    out = tmp_path / "out.jsonl"
    result = run("merge", str(nuclei), str(zap), "-o", str(out), "--no-memory")
    assert "1 perhaps the same (see" in result.stdout
    text = Path(str(out) + ".perhaps.txt").read_text()
    assert "name is missing" in text


def test_sarif_output_is_valid_json_with_the_reasons(tmp_path: Path) -> None:
    out = tmp_path / "out.sarif"
    assert run("merge", *REAL, "-o", str(out), "--format", "sarif", "--no-memory").returncode == 0
    data = json.loads(out.read_text())
    assert data["version"] == "2.1.0"
    results = data["runs"][0]["results"]
    assert any("table row W-014" in r["message"]["text"] for r in results)
    assert all(r["partialFingerprints"]["samefinding/v1"].startswith("F-") for r in results)


def test_scope_sets_other_hosts_apart_and_loses_nothing(tmp_path: Path) -> None:
    lines = [
        nuclei_line("a", matched="https://in.test/"),
        nuclei_line("b", matched="https://out.test/x"),
        nuclei_line("c", matched="", host=""),
    ]
    scan = write(tmp_path / "n.jsonl", "\n".join(lines) + "\n")
    scope = write(tmp_path / "scope.txt", "# agreed\nin.test\n*.lab.test\n198.51.100.0/24\n")
    out = tmp_path / "out.jsonl"
    result = run("merge", str(scan), "-o", str(out), "--scope", str(scope), "--no-memory")
    assert result.returncode == 0
    assert "2 results are outside the scope" in result.stdout
    lines_out = records(out)
    outside = [r for r in lines_out if r["type"] == "outside_scope"]
    assert sorted(as_str(o["host"]) for o in outside) == ["(no host)", "out.test"]
    findings = [r for r in lines_out if r["type"] == "finding"]
    assert [f["refs"] for f in findings] == [["1:1"]]


def test_a_bad_scope_file_is_refused(tmp_path: Path) -> None:
    scan = write(tmp_path / "n.jsonl", nuclei_line("a") + "\n")
    for text in ("", "a b\n", "*.\n", "x*y\n"):
        scope = write(tmp_path / "scope.txt", text)
        result = run("merge", str(scan), "-o", "-", "--scope", str(scope), "--no-memory")
        assert result.returncode == 1, text


def test_split_undoes_a_merge_and_the_next_merge_remembers(tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    memory = tmp_path / "mem" / "apart.json"
    assert run("merge", *REAL, "-o", str(out), "--memory", str(memory)).returncode == 0
    target = next(r for r in records(out) if r["type"] == "finding" and r["row"] == "W-007")
    new = tmp_path / "split.jsonl"
    result = run("split", str(target["id"]), str(out), "-o", str(new), "--memory", str(memory))
    assert result.returncode == 0, result.stderr
    assert "5 pairs remembered" in result.stdout
    after = records(new)
    assert not [r for r in after if r.get("id") == target["id"]]
    parts = [r for r in after if r["type"] == "finding" and r["kind"] == "split"]
    assert len(parts) == 2
    assert number(after[0], "findings") == number(records(out)[0], "findings") + 1
    again = tmp_path / "again.jsonl"
    merged = run("merge", *REAL, "-o", str(again), "--memory", str(memory))
    assert merged.returncode == 0
    groups = [set(strings(r, "refs")) for r in records(again) if r["type"] == "finding"]
    assert not any(set(strings(target, "refs")) <= group for group in groups)
    assert records(again)[0]["splits_remembered"] == 5


def test_split_errors_are_named(tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    run("merge", *REAL, "-o", str(out), "--no-memory")
    memory = str(tmp_path / "m.json")
    assert (
        "no finding F-nope"
        in run("split", "F-nope", str(out), "-o", str(tmp_path / "x"), "--memory", memory).stderr
    )
    single = next(
        r for r in records(out) if r["type"] == "finding" and len(as_list(r["results"])) == 1
    )
    assert (
        "nothing to split"
        in run(
            "split", str(single["id"]), str(out), "-o", str(tmp_path / "y"), "--memory", memory
        ).stderr
    )
    junk = write(tmp_path / "junk.jsonl", "not json\n")
    assert (
        run("split", "F-1", str(junk), "-o", str(tmp_path / "z"), "--memory", memory).returncode
        == 1
    )
    assert (
        run(
            "split", "F-1", str(tmp_path / "gone"), "-o", str(tmp_path / "w"), "--memory", memory
        ).returncode
        == 1
    )


def test_a_corrupt_memory_file_stops_the_merge(tmp_path: Path) -> None:
    memory = write(tmp_path / "apart.json", "{not what we wrote")
    result = run("merge", REAL[0], "-o", "-", "--memory", str(memory))
    assert result.returncode == 1
    assert "not what samefinding wrote" in result.stderr


def test_the_default_memory_lives_in_the_state_directory(tmp_path: Path) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state"), "LOCALAPPDATA": str(tmp_path / "state")}
    out = tmp_path / "out.jsonl"
    run("merge", *REAL, "-o", str(out), env=env)
    target = next(r for r in records(out) if r["type"] == "finding" and r["row"] == "W-007")
    assert (
        run(
            "split", str(target["id"]), str(out), "-o", str(tmp_path / "s.jsonl"), env=env
        ).returncode
        == 0
    )
    assert (tmp_path / "state" / "samefinding" / "apart.json").is_file()


def test_table_lists_the_rows_and_the_doubts() -> None:
    result = run("table")
    assert result.returncode == 0
    assert "W-001  Cookie without Secure flag  (place: cookie)" in result.stdout
    assert "perhaps only:" in result.stdout
    assert "zap 90004 90004-2" in result.stdout


def test_an_extra_table_is_checked_and_used(tmp_path: Path) -> None:
    extra = write(
        tmp_path / "extra.toml", '[[row]]\nid = "U-1"\nname = "x"\nplace = "bogus"\nmember = []\n'
    )
    assert run("table", "--file", str(extra)).returncode == 1
    clash = write(
        tmp_path / "clash.toml",
        ROW.format(id="W-001"),
    )
    assert "defined twice" in run("table", "--file", str(clash)).stderr
    good = write(
        tmp_path / "good.toml",
        ROW.format(id="U-1").replace('name = "x"', 'name = "mine"'),
    )
    assert "U-1  mine" in run("table", "--file", str(good)).stdout


def test_control_characters_in_scanner_text_never_reach_the_terminal(tmp_path: Path) -> None:
    evil = "sid\x1b]0;x\x07\u202e\x1b[31m"
    nuclei = write(
        tmp_path / "n.jsonl",
        nuclei_line("cookies-without-secure", extracted=[evil], matched="shop.test:8443") + "\n",
    )
    zap = write(
        tmp_path / "z.json",
        json.dumps(
            {
                "@programName": "ZAP",
                "site": [
                    {
                        "@name": "https://shop.test:8443",
                        "alerts": [
                            {
                                "pluginid": "10011",
                                "alert": "c\x1b[0m",
                                "riskcode": "1",
                                "instances": [{"uri": "https://shop.test:8443/", "param": evil}],
                            }
                        ],
                    }
                ],
            }
        ),
    )
    odd = tmp_path / "broken.xml"
    odd.write_text("<broken")
    out = tmp_path / "out.jsonl"
    result = run("merge", str(nuclei), str(zap), str(odd), "-o", str(out), "--no-memory")
    assert "same cookie" in result.stdout
    for stream in (result.stdout, result.stderr, out.read_text()):
        for bad in ("\x1b", "\u202e", "\x07"):
            assert bad not in stream


def test_a_directory_as_output_is_an_error_not_a_trace(tmp_path: Path) -> None:
    result = run("merge", REAL[0], "-o", str(tmp_path), "--no-memory", "--replace")
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


def test_max_file_mib_must_be_positive() -> None:
    assert run("merge", REAL[0], "-o", "-", "--max-file-mib", "0").returncode == 2


def test_a_lost_result_is_a_fault_with_exit_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pipeline, "match", lambda *_a: Outcome([], [], 0, []))
    monkeypatch.setattr(sys, "argv", ["samefinding", "merge", REAL[0], "-o", "-", "--no-memory"])
    assert cli.main() == 1


def test_merge_takes_an_extra_table_and_keeps_evidence_when_asked(tmp_path: Path) -> None:
    table = write(
        tmp_path / "t.toml",
        '[[row]]\nid = "U-1"\nname = "mine"\nplace = "origin"\n'
        'member = [{tool = "nuclei", id = "mine-a"}, {tool = "zap", id = "999"}]\n',
    )
    one = write(
        tmp_path / "n.jsonl",
        nuclei_line("mine-a", matched="https://shop.test:8443/", request="REQ-MARKER") + "\n",
    )
    two = write(
        tmp_path / "z.json",
        json.dumps(
            {
                "@programName": "ZAP",
                "site": [
                    {
                        "@name": "https://shop.test:8443",
                        "alerts": [{"pluginid": "999", "alert": "a", "instances": []}],
                    }
                ],
            }
        ),
    )
    plain = tmp_path / "plain.jsonl"
    kept = tmp_path / "kept.jsonl"
    base = ["merge", str(one), str(two), "--table", str(table), "--no-memory"]
    first = run(*base, "-o", str(plain))
    assert "table row U-1 (mine)" in first.stdout
    assert run(*base, "-o", str(kept), "--with-evidence").returncode == 0
    assert "REQ-MARKER" not in plain.read_text()
    assert "REQ-MARKER" in kept.read_text()


def test_a_scope_or_table_that_is_too_big_or_not_a_file_is_refused(tmp_path: Path) -> None:
    scan = write(tmp_path / "n.jsonl", nuclei_line("a") + "\n")
    big = write(tmp_path / "big.txt", "a.test\n" * 300_000)
    assert "larger than" in run("merge", str(scan), "-o", "-", "--scope", str(big)).stderr
    assert "larger than" in run("merge", str(scan), "-o", "-", "--table", str(big)).stderr
    assert run("merge", str(scan), "-o", "-", "--scope", str(tmp_path)).returncode == 1
    assert run("merge", str(scan), "-o", "-", "--scope", str(tmp_path / "none")).returncode == 1


def test_evidence_is_never_written_to_standard_output() -> None:
    result = run("merge", REAL[0], "-o", "-", "--with-evidence", "--no-memory")
    assert result.returncode == 2
    assert "file only" in result.stderr
    assert result.stdout == ""


def test_a_result_with_too_many_values_names_what_was_not_used(tmp_path: Path) -> None:
    line = nuclei_line("cookies-without-secure", extracted=[f"c{i}" for i in range(150)])
    out = tmp_path / "out.jsonl"
    result = run("merge", str(write(tmp_path / "n.jsonl", line + "\n")), "-o", str(out))
    assert result.returncode == 0
    assert "150 extracted values" in " ".join(as_str(n) for n in as_list(records(out)[0]["notes"]))
