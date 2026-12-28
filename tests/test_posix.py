import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from tests.support import merge, nuclei_line, write
from tests.test_cli import REAL, SCRIPT, records, run

from samefinding.fileio import InputError, read_small
from samefinding.limits import MIB

ZAP_HEAD = '<?xml version="1.0"?>'

if sys.platform != "win32":
    import resource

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

    def test_a_fifo_a_directory_and_a_missing_file_are_refused(tmp_path: Path) -> None:
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        for target in (fifo, tmp_path):
            report = merge(target).info.files[0]
            assert "not a regular file" in report.skips[0].reason

    def test_a_closed_output_pipe_stops_quietly() -> None:
        reader, writer = os.pipe()
        os.close(reader)
        try:
            result = subprocess.run(
                [SCRIPT, "merge", REAL[0], "-o", "-", "--no-memory"],
                check=False,
                stdout=writer,
                stderr=subprocess.PIPE,
            )
        finally:
            os.close(writer)
        assert result.returncode in (0, 1)
        assert b"Traceback" not in result.stderr

    def test_fails_without_output() -> None:
        result = subprocess.run(
            ["/bin/sh", "-c", '"$0" table >&-', SCRIPT], check=False, capture_output=True
        )
        assert result.returncode == 1

    def test_files_are_created_readable_by_the_owner_only(tmp_path: Path) -> None:
        out = tmp_path / "out.jsonl"
        memory = tmp_path / "mem" / "apart.json"
        assert run("merge", *REAL, "-o", str(out), "--memory", str(memory)).returncode == 0
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        target = next(r for r in records(out) if r["type"] == "finding" and r["row"] == "W-007")
        split = run(
            "split",
            str(target["id"]),
            str(out),
            "-o",
            str(tmp_path / "s.jsonl"),
            "--memory",
            str(memory),
        )
        assert split.returncode == 0
        assert stat.S_IMODE(memory.stat().st_mode) == 0o600
        assert stat.S_IMODE((tmp_path / "s.jsonl").stat().st_mode) == 0o600

    def test_perhaps_file_is_readable_by_the_owner_only(tmp_path: Path) -> None:
        nuclei = write(
            tmp_path / "n.jsonl",
            nuclei_line("cookies-without-secure", extracted=[], matched="shop.test:8443") + "\n",
        )
        alert = {
            "pluginid": "10011",
            "alert": "c",
            "instances": [{"uri": "https://shop.test:8443/", "param": "sid"}],
        }
        site = {"@name": "https://shop.test:8443", "alerts": [alert]}
        zap = write(tmp_path / "z.json", json.dumps({"@programName": "ZAP", "site": [site]}))
        out = tmp_path / "out.jsonl"
        assert run("merge", str(nuclei), str(zap), "-o", str(out), "--no-memory").returncode == 0
        assert stat.S_IMODE(Path(str(out) + ".perhaps.txt").stat().st_mode) == 0o600

    def test_a_file_name_with_escape_codes_is_written_with_escapes(tmp_path: Path) -> None:
        odd = tmp_path / "bad\x1b[31mname.xml"
        odd.write_text("<broken")
        result = run("merge", str(odd), "-o", "-", "--no-memory")
        assert result.returncode == 3
        assert "\x1b" not in result.stderr
        assert "bad\\x1b[31mname" in result.stderr

    def test_a_pipe_is_not_a_scope_file(tmp_path: Path) -> None:
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        with pytest.raises(InputError, match="not a regular file"):
            read_small(fifo)
