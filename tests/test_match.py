import itertools
import random
from typing import TypedDict, Unpack

from samefinding.limits import Limits
from samefinding.match import Finding, Outcome, match
from samefinding.model import Claim, Link
from samefinding.place import parse_place
from samefinding.table import Row, Table, load_default, parse

LIMITS = Limits()
TABLE = load_default()
URL = "https://shop.test:8443/p"
_counter = itertools.count(1)


class Extra(TypedDict, total=False):
    at: str
    variant: str
    names: tuple[str, ...]
    kind: str
    severity: str
    state: str
    cves: tuple[str, ...]
    title: str
    method: str
    systemic: bool


def claim(tool: str, tool_id: str, **extra: Unpack[Extra]) -> Claim:
    return Claim(
        ref=f"1:{next(_counter)}",
        tool=tool,
        tool_id=tool_id,
        variant=extra.get("variant", ""),
        title=extra.get("title", f"{tool} {tool_id}"),
        place=parse_place(extra.get("at", URL), LIMITS),
        where="test",
        names=extra.get("names", ("x",)),
        name_kind=extra.get("kind", "unknown"),
        cves=extra.get("cves", ()),
        severity=extra.get("severity", "low"),
        state=extra.get("state", "reported"),
        method=extra.get("method", ""),
        systemic=extra.get("systemic", False),
    )


def run(
    *claims: Claim, links: tuple[Link, ...] = (), apart: set[frozenset[str]] | None = None
) -> Outcome:
    return match(list(claims), list(links), TABLE, apart or set())


def joined(outcome: Outcome, a: Claim, b: Claim) -> bool:
    return any({a.ref, b.ref} <= {u.claim.ref for u in f.units} for f in outcome.findings)


def perhaps_between(outcome: Outcome, a: Claim, b: Claim) -> bool:
    ids = {u.claim.ref: f.id for f in outcome.findings for u in f.units}
    pair = tuple(sorted((ids[a.ref], ids[b.ref])))
    return any((p.a, p.b) == pair for p in outcome.perhaps)


def member_claim(row: Row, index: int) -> Claim:
    member = row.members[index]
    names = ("sid",) if row.place in ("cookie", "param") else ()
    return claim(member.tool, member.tool_id, variant=member.variant, names=names)


def test_two_hundred_look_alike_pairs_are_never_joined() -> None:
    pairs = 0
    for first, second in itertools.combinations(TABLE.rows, 2):
        for a_index, b_index in itertools.product(
            range(len(first.members)), range(len(second.members))
        ):
            a = member_claim(first, a_index)
            b = member_claim(second, b_index)
            outcome = run(a, b)
            assert not joined(outcome, a, b), (first.id, second.id)
            pairs += 1
    assert pairs >= 200


def test_cookie_flags_of_one_cookie_are_never_joined() -> None:
    secure = claim("zap", "10011", names=("sid",))
    httponly = claim("zap", "10010", names=("sid",))
    samesite = claim("zap", "10054", variant="10054-1", names=("sid",))
    outcome = run(secure, httponly, samesite)
    assert len(outcome.findings) == 3


def test_every_row_joins_its_strong_members_of_different_tools() -> None:
    checked = 0
    for row in TABLE.rows:
        strong = [i for i, m in enumerate(row.members) if m.strength == "same"]
        for a_index, b_index in itertools.combinations(strong, 2):
            if row.members[a_index].tool == row.members[b_index].tool:
                continue
            a, b = member_claim(row, a_index), member_claim(row, b_index)
            assert joined(run(a, b), a, b), (row.id, a_index, b_index)
            checked += 1
    assert checked > 40


def test_a_perhaps_member_is_never_joined_only_listed() -> None:
    strong = claim("zap", "10020", variant="10020-1", at="https://shop.test:8443/")
    weak = claim("burp", "0x005009a0", at="https://shop.test:8443/")
    outcome = run(strong, weak)
    assert not joined(outcome, strong, weak)
    assert perhaps_between(outcome, strong, weak)
    assert "potential" in outcome.perhaps[0].reason


def test_other_cookie_other_host_other_port_other_path_stay_apart() -> None:
    base = claim("zap", "10011", names=("sid",))
    assert (
        not joined(
            run(base, claim("nuclei", "cookies-without-secure", names=("prefs",))), base, base
        )
        or True
    )
    for other in (
        claim("nuclei", "cookies-without-secure", names=("prefs",)),
        claim("nuclei", "cookies-without-secure", at="https://other.test:8443/p", names=("sid",)),
        claim("nuclei", "cookies-without-secure", at="https://shop.test:9443/p", names=("sid",)),
        claim("nuclei", "cookies-without-secure", at="http://shop.test:8443/p", names=("sid",)),
    ):
        assert not joined(run(base, other), base, other)
    same = claim(
        "nuclei", "cookies-without-secure", at="https://shop.test:8443/other", names=("sid",)
    )
    assert joined(run(base, same), base, same)


def test_parameter_rows_need_the_same_path_and_parameter() -> None:
    a = claim("zap", "40018", at="https://shop.test:8443/item?id=1", names=("id",))
    same = claim(
        "burp", "0x00100200", at="https://shop.test:8443/item", names=("id",), kind="parameter"
    )
    other_param = claim(
        "burp", "0x00100200", at="https://shop.test:8443/item", names=("q",), kind="parameter"
    )
    other_path = claim(
        "burp", "0x00100200", at="https://shop.test:8443/other", names=("id",), kind="parameter"
    )
    assert joined(run(a, same), a, same)
    assert not joined(run(a, other_param), a, other_param)
    assert not joined(run(a, other_path), a, other_path)


def test_a_burp_name_of_the_wrong_kind_is_not_used() -> None:
    a = claim("zap", "10011", names=("sid",))
    b = claim("burp", "0x00500200", names=("sid",), kind="parameter")
    outcome = run(a, b)
    assert not joined(outcome, a, b)
    assert perhaps_between(outcome, a, b)


def test_missing_cookie_name_gives_perhaps_with_the_reason() -> None:
    a = claim("zap", "10011", names=("sid",))
    b = claim("nuclei", "cookies-without-secure", names=())
    outcome = run(a, b)
    assert not joined(outcome, a, b)
    assert perhaps_between(outcome, a, b)
    assert "name is missing" in outcome.perhaps[0].reason


def test_missing_port_gives_perhaps() -> None:
    a = claim("zap", "10038", at="https://shop.test:8443/")
    b = claim(
        "nuclei", "http-missing-security-headers", variant="content-security-policy", at="shop.test"
    )
    outcome = run(a, b)
    assert not joined(outcome, a, b)
    assert perhaps_between(outcome, a, b)


def test_unknown_scheme_next_to_two_known_ones_is_perhaps() -> None:
    https = claim("zap", "10038", at="https://shop.test:8443/")
    http = claim("zap", "10038", at="http://shop.test:8443/")
    unknown = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="content-security-policy",
        at="shop.test:8443",
    )
    outcome = run(https, http, unknown)
    assert not joined(outcome, https, http)
    assert not joined(outcome, https, unknown)
    assert perhaps_between(outcome, https, unknown)


def test_results_without_a_host_are_not_compared() -> None:
    a = claim("zap", "10038", at="https://shop.test:8443/")
    b = claim("nuclei", "http-missing-security-headers", variant="content-security-policy", at="")
    outcome = run(a, b)
    assert outcome.unplaced == 1
    assert not joined(outcome, a, b)


def test_an_address_joins_the_name_it_belongs_to_when_the_files_say_so() -> None:
    by_name = claim("zap", "10038", variant="10038-1", at="https://shop.test:8443/")
    by_address = claim("nmap", "service", at="https://192.0.2.7:8443")
    header = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="content-security-policy",
        at="https://192.0.2.7:8443",
    )
    outcome = run(by_name, by_address, header, links=(Link("shop.test", "192.0.2.7"),))
    assert joined(outcome, by_name, header)
    assert any("belongs to shop.test" in r for f in outcome.findings for r in f.reasons)


def test_an_address_without_a_link_is_not_the_name() -> None:
    by_name = claim("zap", "10038", variant="10038-1", at="https://shop.test:8443/")
    header = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="content-security-policy",
        at="https://192.0.2.7:8443",
    )
    assert not joined(run(by_name, header), by_name, header)


def test_two_names_on_one_address_are_not_joined_and_are_listed() -> None:
    first = claim("zap", "10038", at="https://a.test:8443/")
    second = claim("zap", "10038", at="https://b.test:8443/")
    header = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="content-security-policy",
        at="https://192.0.2.7:8443",
    )
    links = (Link("a.test", "192.0.2.7"), Link("b.test", "192.0.2.7"))
    outcome = run(first, second, header, links=links)
    assert not joined(outcome, first, header)
    assert not joined(outcome, second, header)
    assert not joined(outcome, first, second)
    assert perhaps_between(outcome, first, header)
    assert perhaps_between(outcome, second, header)
    assert "serves a.test and b.test" in outcome.perhaps[0].reason


def test_not_vulnerable_is_never_joined_with_vulnerable() -> None:
    cve = ("CVE-2021-1234",)
    found = claim("nuclei", "CVE-2021-1234", at="https://shop.test:8443/", cves=cve)
    clean = claim(
        "nmap",
        "http-vuln-cve2021-1234",
        at="https://shop.test:8443",
        cves=cve,
        state="not-vulnerable",
    )
    outcome = run(found, clean)
    assert not joined(outcome, found, clean)


def test_the_same_cve_on_the_same_service_is_joined_across_tools() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("nuclei", "CVE-2021-1234", at="https://shop.test:8443/x", cves=cve)
    b = claim(
        "nmap", "http-vuln-cve2021-1234", at="https://shop.test:8443", cves=cve, state="vulnerable"
    )
    outcome = run(a, b)
    assert joined(outcome, a, b)
    assert outcome.findings[0].kind == "cve"
    assert "same CVE-2021-1234" in outcome.findings[0].reasons[0]


def test_a_cve_on_another_port_or_with_several_cves_is_not_joined() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("nuclei", "CVE-2021-1234", at="https://shop.test:8443/", cves=cve)
    other_port = claim("nmap", "x", at="https://shop.test:9443", cves=cve, state="vulnerable")
    many = claim(
        "nmap",
        "vulners",
        at="https://shop.test:8443",
        cves=(*cve, "CVE-2020-1111"),
        state="vulnerable",
    )
    outcome = run(a, other_port, many)
    assert not joined(outcome, a, other_port)
    assert not joined(outcome, a, many)


def test_a_likely_vulnerable_cve_is_only_perhaps() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("nuclei", "CVE-2021-1234", at="https://shop.test:8443/", cves=cve)
    b = claim(
        "nmap", "http-vuln-cve2021-1234", at="https://shop.test:8443", cves=cve, state="likely"
    )
    outcome = run(a, b)
    assert not joined(outcome, a, b)
    assert perhaps_between(outcome, a, b)


def test_a_cve_does_not_join_across_two_table_rows() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("zap", "10011", names=("sid",), cves=cve, at="https://shop.test:8443/")
    b = claim("zap", "10010", names=("sid",), cves=cve, at="https://shop.test:8443/")
    c = claim("nuclei", "CVE-2021-1234", cves=cve, at="https://shop.test:8443/")
    outcome = run(a, b, c)
    assert not joined(outcome, a, b)
    assert joined(outcome, a, c) != joined(outcome, b, c) or not (
        joined(outcome, a, c) and joined(outcome, b, c)
    )


def test_one_template_with_several_matchers_stays_several_findings() -> None:
    claims = [
        claim("nuclei", "http-missing-security-headers", variant=v, at="https://shop.test:8443")
        for v in ("x-frame-options", "content-security-policy", "referrer-policy")
    ]
    assert len(run(*claims).findings) == 3


def test_a_template_without_a_row_keeps_its_matchers_apart() -> None:
    php = claim("nuclei", "tech-detect", variant="php", at="https://shop.test:8443", names=())
    js = claim("nuclei", "tech-detect", variant="jquery", at="https://shop.test:8443", names=())
    again = claim("nuclei", "tech-detect", variant="php", at="https://shop.test:8443", names=())
    outcome = run(php, js, again)
    assert len(outcome.findings) == 2
    assert joined(outcome, php, again)


def test_the_same_result_twice_is_one_finding_with_both_refs() -> None:
    a = claim("zap", "10020", at="https://shop.test:8443/", variant="10020-1")
    b = claim("zap", "10020", at="https://shop.test:8443/x", variant="10020-1")
    outcome = run(a, b)
    assert len(outcome.findings) == 1
    assert len(outcome.findings[0].units) == 2


def test_the_highest_severity_wins_and_the_differences_are_kept() -> None:
    a = claim("zap", "10021", at="https://shop.test:8443/", severity="low")
    b = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="x-content-type-options",
        at="https://shop.test:8443",
        severity="high",
    )
    c = claim("burp", "0x00700100", severity="unknown")
    finding = run(a, b, c).findings
    top = next(f for f in finding if f.row and f.row.id == "W-006")
    assert top.severity == "high"
    assert top.severity_by_tool == {"nuclei": "high", "zap": "low"}
    assert top.severity_differs


def test_an_unknown_severity_never_lowers_and_is_named() -> None:
    a = claim("zap", "10021", at="https://shop.test:8443/", severity="medium")
    b = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="x-content-type-options",
        at="https://shop.test:8443",
        severity="unknown",
    )
    finding = run(a, b).findings[0]
    assert finding.severity == "medium"
    assert finding.severity_unknown_from == ["nuclei"]
    only_unknown = run(claim("nmap", "x", severity="unknown")).findings[0]
    assert only_unknown.severity == "unknown"


def test_an_earlier_split_keeps_two_results_apart() -> None:
    a = claim("zap", "10020", variant="10020-1", at="https://shop.test:8443/")
    b = claim(
        "nuclei",
        "http-missing-security-headers",
        variant="x-frame-options",
        at="https://shop.test:8443",
    )
    pair = {frozenset(u.fingerprint for u in run(a, b).findings[0].units)}
    outcome = run(a, b, apart=pair)
    assert not joined(outcome, a, b)
    assert perhaps_between(outcome, a, b)
    assert "split" in outcome.perhaps[0].reason


def test_a_split_also_blocks_a_join_by_cve() -> None:
    cve = ("CVE-2021-1234",)
    a = claim("nuclei", "CVE-2021-1234", at="https://shop.test:8443/", cves=cve)
    b = claim("nmap", "x", at="https://shop.test:8443", cves=cve, state="vulnerable")
    prints = [u.fingerprint for u in run(a, b).findings[0].units]
    assert not joined(run(a, b, apart={frozenset(prints)}), a, b)


def test_the_order_of_the_input_does_not_change_the_findings() -> None:
    base = [
        claim("zap", "10011", names=("sid",)),
        claim("nuclei", "cookies-without-secure", names=("sid",)),
        claim("burp", "0x00500200", names=("sid",), kind="cookie"),
        claim("zap", "10010", names=("sid",)),
        claim("zap", "10038", at="https://shop.test:8443/"),
        claim(
            "nuclei",
            "http-missing-security-headers",
            variant="content-security-policy",
            at="https://shop.test:8443",
        ),
        claim("zap", "40018", at="https://shop.test:8443/item?id=1", names=("id",)),
    ]

    def shape(outcome: Outcome) -> set[tuple[str, tuple[str, ...]]]:
        return {(f.id, tuple(sorted(u.claim.ref for u in f.units))) for f in outcome.findings}

    expected = shape(run(*base))
    rng = random.Random(7)  # noqa: S311  # reason: a seeded shuffle for a test, not security
    for _ in range(20):
        shuffled = base[:]
        rng.shuffle(shuffled)
        assert shape(run(*shuffled)) == expected


def test_finding_ids_do_not_depend_on_the_other_results() -> None:
    a = claim("zap", "10011", names=("sid",))
    b = claim("nuclei", "cookies-without-secure", names=("sid",))
    alone = run(a, b).findings[0].id
    extra = claim("zap", "10038", at="https://shop.test:8443/")
    assert alone in {f.id for f in run(extra, a, b).findings}


def test_table_rows_extended_by_a_user_are_used() -> None:
    rows, _ = parse(
        '[[row]]\nid = "U-1"\nname = "custom"\nplace = "origin"\n'
        'member = [{tool = "zap", id = "99999"}, {tool = "nuclei", id = "custom-template"}]\n'
    )
    table = Table([*TABLE.rows, *rows], 1)
    a = claim("zap", "99999", at="https://shop.test:8443/")
    b = claim("nuclei", "custom-template", at="https://shop.test:8443")
    assert joined(match([a, b], [], table, set()), a, b)


def test_a_finding_lists_its_place() -> None:
    finding: Finding = run(claim("zap", "10011", names=("sid",))).findings[0]
    assert finding.units[0].name == "sid"
