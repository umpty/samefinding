import json

import pytest
from tests.golden import EXPECTED, archives, run_archive

from samefinding.table import load_default

NAMES = [a.name.removesuffix(".tar.gz") for a in archives()]


def test_there_are_real_scans_of_every_application() -> None:
    assert {"lab", "login", "vulnapp", "bodgeit"} <= set(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_the_real_scan_gives_the_expected_result(name: str) -> None:
    expected = json.loads(EXPECTED.read_text())[name]
    archive = next(a for a in archives() if a.name == f"{name}.tar.gz")
    assert run_archive(archive) == expected


def test_a_row_is_marked_as_seen_exactly_when_the_real_scans_join_two_tools_on_it() -> None:
    expected = json.loads(EXPECTED.read_text())
    joined = {e.split()[0] for app in expected.values() for e in app["joined_across_tools"]}
    seen = {row.id for row in load_default().rows if row.source == "run"}
    assert seen == joined


def test_a_site_with_a_login_form_still_joins_headers_and_cookies() -> None:
    login = json.loads(EXPECTED.read_text())["login"]
    assert login["findings"] == 39
    assert login["perhaps"] == 1
    assert "W-005 nuclei+zap x6" in login["joined_across_tools"]
    assert "W-002 nuclei+zap x6" in login["joined_across_tools"]
