import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from samefinding.model import SEVERITIES, UNKNOWN, Claim, Link, severity_rank
from samefinding.table import Member, Row, Table

POSITIVE = ("reported", "vulnerable", "open")
MAX_PERHAPS_PER_UNIT = 20
MAX_COMPARISONS = 5_000_000
MAX_HEADS = 20
ID_LENGTH = 8
KEEPS = "its results keep their own title"
ZAP_NAME_DOUBT = "ZAP does not say whether this is a cookie or a parameter"
MAX_UNMATCHED = 50
MAX_EXAMINED = 200
PAIR = 2
MIN_TOOLS = 2


@dataclass(slots=True)
class Unit:
    index: int
    claim: Claim
    name: str | None
    row: Row | None
    member: Member | None
    host: str | None
    via: str
    shares_address: tuple[str, ...]
    fingerprint: str
    state_class: str
    weak: str
    group: str
    rest: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    extra: str = ""
    guessed: bool = False
    extra_names: tuple[str, ...] = ()

    @property
    def shown_name(self) -> str | None:
        if not self.name:
            return None
        if self.row is not None and self.row.place in ("cookie", "param"):
            return self.name
        if self.row is None and self.claim.name_kind != "extracted":
            return self.name
        return None


@dataclass(slots=True)
class Finding:
    id: str
    key: str
    row: Row | None
    kind: str
    units: list[Unit]
    reasons: list[str] = field(default_factory=list)
    severity: str = UNKNOWN
    severity_by_tool: dict[str, str] = field(default_factory=dict)
    severity_differs: bool = False
    severity_unknown_from: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Perhaps:
    a: str
    b: str
    reason: str


@dataclass(slots=True)
class Outcome:
    findings: list[Finding]
    perhaps: list[Perhaps]
    unplaced: int
    notes: list[str]
    unmatched: list[tuple[str, str, int]] = field(default_factory=list)


class _Sets:
    def __init__(self, size: int, fingerprints: list[str], apart: set[frozenset[str]]) -> None:
        self.parent = list(range(size))
        self.members: dict[int, set[str]] = {i: {fingerprints[i]} for i in range(size)}
        self.apart: dict[str, set[str]] = defaultdict(set)
        for pair in apart:
            if len(pair) == PAIR:
                first, second = tuple(pair)
                self.apart[first].add(second)
                self.apart[second].add(first)

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def blocked(self, a: int, b: int) -> bool:
        ra, rb = self.find(a), self.find(b)
        small, large = sorted((self.members[ra], self.members[rb]), key=len)
        return any(self.apart[fp] & large for fp in small if fp in self.apart)

    def union(self, a: int, b: int) -> bool:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return True
        if self.blocked(ra, rb):
            return False
        self.parent[rb] = ra
        self.members[ra] |= self.members.pop(rb)
        return True


def _state_class(state: str) -> str:
    return "pos" if state in POSITIVE else state


def _weak_reason(member: Member | None, state: str) -> str:
    if member is not None and member.strength == "perhaps":
        return member.why
    if state == "likely":
        return "the scanner says only that it is likely"
    return ""


def _table_note(claim: Claim, member: Member | None, table: Table) -> str | None:
    if not (member is None or member.guess) or not table.knows(claim.tool, claim.tool_id):
        return None
    if table.named_unknown(claim.tool, claim.tool_id, claim.variant, claim.title):
        return None
    which = claim.variant or claim.title
    return f"{claim.tool} {claim.tool_id}: {which!r} is not in the table: {KEEPS}"


def _unsure_name(claim: Claim, name: str | None, row: Row | None) -> bool:
    return (
        row is not None
        and row.place == "param"
        and claim.tool == "zap"
        and claim.method == "GET"
        and bool(name)
        and "/" not in (name or "")
        and name not in claim.place.query_names
    )


def _build_units(
    claims: list[Claim], table: Table, links: list[Link]
) -> tuple[list[Unit], list[str]]:
    notes: dict[str, None] = {}
    names_of: dict[str, set[str]] = defaultdict(set)
    for link in links:
        names_of[link.address].add(link.name)
    units: list[Unit] = []
    for claim in claims:
        found = table.lookup(claim.tool, claim.tool_id, claim.variant, claim.title)
        row, member = found or (None, None)
        note = _table_note(claim, member, table)
        if note:
            notes[note] = None
        names: list[str | None]
        usable = list(claim.names)
        if row is not None and row.place == "cookie":
            usable = usable if claim.name_kind in ("unknown", "cookie", "extracted") else []
            names = list(dict.fromkeys(usable)) or [None]
        elif row is not None and row.place == "param":
            usable = usable if claim.name_kind in ("unknown", "parameter") else []
            names = list(dict.fromkeys(usable)) or [None]
        elif row is None:
            names = ["|".join(sorted(claim.names))] if claim.names else [""]
        else:
            names = [None]
        host = claim.place.host
        via = ""
        shares: tuple[str, ...] = ()
        if host is not None and claim.place.is_ip:
            candidates = sorted(names_of.get(host, set()))
            if len(candidates) == 1:
                via = f"address {host} belongs to {candidates[0]} in the files"
                host = candidates[0]
            elif len(candidates) > 1:
                shares = tuple(candidates)
        group = (
            row.id
            if row is not None
            else f"~{claim.tool}:{claim.tool_id}:{claim.variant}:{claim.method}"
        )
        for name in names:
            units.append(
                Unit(
                    index=len(units),
                    claim=claim,
                    name=name,
                    row=row,
                    member=member,
                    host=host,
                    via=via,
                    shares_address=shares,
                    fingerprint="",
                    state_class=_state_class(claim.state),
                    weak=_weak_reason(member, claim.state)
                    or (ZAP_NAME_DOUBT if _unsure_name(claim, name, row) else ""),
                    guessed=member is not None and member.guess,
                    group=group,
                )
            )
    return units, list(notes)


def _fill_keys(unit: Unit) -> None:
    place = unit.claim.place
    kind = unit.row.place if unit.row is not None else "param"
    rest: list[str] = [str(place.port) if place.port is not None else ""]
    missing: list[str] = []
    if unit.host is None:
        missing.append("host")
    host_level = unit.claim.tool == "nmap" and unit.claim.where == "host script"
    if place.port is None and not host_level:
        missing.append("port")
    if kind in ("url", "param") and unit.claim.tool != "nmap":
        rest.append(place.path or "")
        if place.path is None:
            missing.append("path")
    if kind in ("cookie", "param") or unit.row is None:
        rest.append(unit.name or "")
        if unit.name is None:
            missing.append("name")
    others = [(n, d) for n, d in place.query if n != unit.name]
    separate = unit.row.separate_by if unit.row is not None else ("method", "query")
    if "query" in separate:
        unit.extra = "&".join(f"{n}={d}" for n, d in others)
        unit.extra_names = tuple(n for n, _d in others)
    if unit.row is None:
        rest.append(unit.claim.method)
        rest.append(unit.extra)
    unit.rest = tuple(rest)
    unit.missing = tuple(missing)
    parts = [unit.claim.tool, unit.claim.tool_id, unit.claim.variant, unit.host or "", *rest]
    unit.fingerprint = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


class _Matcher:
    def __init__(self, units: list[Unit], apart: set[frozenset[str]]) -> None:
        self.units = units
        self.sets = _Sets(len(units), [u.fingerprint for u in units], apart)
        self.perhaps: dict[tuple[int, int], str] = {}
        self.cve_joined: set[int] = set()
        self.notes: list[str] = []
        self.budget = MAX_COMPARISONS
        self.cut_noted = False
        self.rows: dict[int, set[str]] = {}

    def note_perhaps(self, a: Unit, b: Unit, reason: str) -> None:
        pair = (min(a.index, b.index), max(a.index, b.index))
        self.perhaps.setdefault(pair, reason)

    def join_complete(self) -> None:
        buckets: dict[tuple[str, str, str, tuple[str, ...]], list[Unit]] = defaultdict(list)
        for unit in self.units:
            if unit.host is None or unit.missing:
                continue
            buckets[(unit.group, unit.state_class, unit.host, unit.rest)].append(unit)
        for members in buckets.values():
            self._join_bucket(members)

    def _join_bucket(self, members: list[Unit]) -> None:
        schemes = {u.claim.place.scheme for u in members if u.claim.place.scheme}
        row = members[0].row
        methods = {u.claim.method for u in members if u.claim.method}
        if row is None or "method" not in row.separate_by:
            methods = set()
        subgroups: dict[tuple[str, str, str, str], list[Unit]] = defaultdict(list)
        for unit in members:
            scheme = (unit.claim.place.scheme or "?") if len(schemes) > 1 else ""
            method = (unit.claim.method or "?") if len(methods) > 1 else ""
            weak = (
                f"{unit.claim.tool}:{unit.claim.tool_id}:{unit.claim.variant}:{unit.weak}"
                if unit.weak
                else "S"
            )
            subgroups[(weak, scheme, method, unit.extra)].append(unit)
        heads: list[Unit] = []
        for subgroup in subgroups.values():
            groups: list[list[Unit]] = []
            for unit in subgroup:
                for group in groups:
                    if self.sets.union(group[0].index, unit.index):
                        break
                else:
                    groups.append([unit])
            heads.extend(group[0] for group in groups)
            for group in groups[1:]:
                self.note_perhaps(groups[0][0], group[0], "an earlier split keeps these two apart")
        if len(heads) > MAX_HEADS:
            self.notes.append(
                f"result {heads[0].claim.ref}: more than {MAX_HEADS} variants of one place, "
                "not all doubts are listed"
            )
        for i, a in enumerate(heads[:MAX_HEADS]):
            for b in heads[i + 1 : MAX_HEADS]:
                self.note_perhaps(a, b, self._why_subgroups(a, b, schemes, methods))

    @staticmethod
    def _why_subgroups(a: Unit, b: Unit, schemes: set[str], methods: set[str]) -> str:
        if a.weak or b.weak:
            return a.weak or b.weak
        reasons = []
        if a.extra != b.extra:
            names = sorted(set(a.extra_names) | set(b.extra_names))
            shown = ", ".join(names) if names else "none"
            reasons.append(f"the other parameters of the query differ in name or value ({shown})")
        if len(methods) > 1 and a.claim.method != b.claim.method:
            reasons.append("the methods differ or one is not given")
        if len(schemes) > 1:
            reasons.append("one of them does not say http or https, and both are used on this port")
        return "; ".join(reasons) or "not enough shared detail"

    def perhaps_incomplete(self) -> None:
        index: dict[tuple[str, str], list[Unit]] = defaultdict(list)
        for unit in self.units:
            if unit.host is not None:
                index[(unit.group, unit.host)].append(unit)
        for unit in self.units:
            if unit.host is not None and unit.missing and unit.state_class == "pos":
                self._compare_incomplete(unit, index[(unit.group, unit.host)])
            if unit.shares_address:
                self._compare_shared(unit, index)
        if self.budget <= 0:
            self.notes.append(
                f"comparing results with a missing part stopped after {MAX_COMPARISONS} "
                "comparisons, so some doubts are not listed"
            )

    def _compare_incomplete(self, unit: Unit, others: list[Unit]) -> None:
        count = 0
        if len(others) > MAX_EXAMINED and not self.cut_noted:
            self.cut_noted = True
            self.notes.append(
                f"comparing results with a missing part looked at the first {MAX_EXAMINED} "
                "results of each group only"
            )
        for other in others[:MAX_EXAMINED]:
            if self.budget <= 0:
                return
            self.budget -= 1
            if other is unit or other.state_class != "pos":
                continue
            if all(a == b or not a or not b for a, b in zip(unit.rest, other.rest, strict=False)):
                self.note_perhaps(
                    unit,
                    other,
                    f"{', '.join(unit.missing)} is missing in the result of {unit.claim.tool}, "
                    "so the places cannot be compared in full",
                )
                count += 1
                if count >= MAX_PERHAPS_PER_UNIT:
                    self.notes.append(
                        f"result {unit.claim.ref}: more than {MAX_PERHAPS_PER_UNIT} candidates, "
                        "the rest are not listed"
                    )
                    return

    def _compare_shared(self, unit: Unit, index: dict[tuple[str, str], list[Unit]]) -> None:
        names = set(unit.shares_address)
        count = 0
        for name in sorted(names):
            for other in index.get((unit.group, name), []):
                if self.budget <= 0:
                    return
                self.budget -= 1
                if (
                    other.state_class != unit.state_class
                    or other.rest != unit.rest
                    or other.missing
                ):
                    continue
                self.note_perhaps(
                    unit,
                    other,
                    f"address {unit.claim.place.host} serves {' and '.join(sorted(names))} in "
                    "these files, so it is not clear which one was scanned",
                )
                count += 1
                if count >= MAX_PERHAPS_PER_UNIT:
                    return

    def join_cve(self) -> None:
        for unit in self.units:
            if unit.row is not None:
                self.rows.setdefault(self.sets.find(unit.index), set()).add(unit.row.id)
        buckets: dict[tuple[str, str, int], list[Unit]] = defaultdict(list)
        for unit in self.units:
            place = unit.claim.place
            if (
                len(unit.claim.cves) == 1
                and unit.host
                and place.port is not None
                and unit.state_class in ("pos", "likely")
                and unit.claim.tool_id != "service"
            ):
                buckets[(unit.claim.cves[0], unit.host, place.port)].append(unit)
        for members in buckets.values():
            tools = {u.claim.tool for u in members}
            if len(tools) < MIN_TOOLS:
                continue
            strong = [u for u in members if not u.weak]
            weak = [u for u in members if u.weak]
            self._cve_union(strong)
            for w in weak:
                for s in strong[:1]:
                    self.note_perhaps(s, w, w.weak)

    def _cve_union(self, members: list[Unit]) -> None:
        if not members:
            return
        first = members[0]
        for unit in members[1:]:
            ra, rb = self.sets.find(first.index), self.sets.find(unit.index)
            rows = self.rows.get(ra, set()) | self.rows.get(rb, set())
            if len(rows) > 1:
                self.note_perhaps(
                    first, unit, "same CVE, but the table puts them in different rows"
                )
            elif self.sets.union(first.index, unit.index):
                self.rows[self.sets.find(first.index)] = rows
                self.cve_joined.add(unit.index)
                self.cve_joined.add(first.index)
            else:
                self.note_perhaps(first, unit, "an earlier split keeps these two apart")


def _finding_key(units: list[Unit], kind: str) -> str:
    keys = []
    for unit in units:
        row = unit.row.id if unit.row else unit.group
        keys.append("|".join([row, unit.host or "", unit.state_class, *unit.rest]))
    if kind == "cve":
        cves = sorted({c for u in units for c in u.claim.cves})
        keys = [f"{cves[0]}|{u.host}|{u.claim.place.port}" for u in units]
    return min(keys)


def _severity(finding: Finding) -> None:
    by_tool: dict[str, str] = {}
    for unit in finding.units:
        tool = unit.claim.tool
        word = unit.claim.severity
        if severity_rank(word) > severity_rank(by_tool.get(tool, UNKNOWN)):
            by_tool[tool] = word
        by_tool.setdefault(tool, word)
    finding.severity_by_tool = dict(sorted(by_tool.items()))
    known = {w for w in by_tool.values() if w in SEVERITIES}
    finding.severity = max(known, key=severity_rank) if known else UNKNOWN
    finding.severity_differs = len(known) > 1
    finding.severity_unknown_from = (
        sorted(t for t, w in by_tool.items() if w not in SEVERITIES) if known else []
    )


def _reasons(finding: Finding) -> list[str]:
    units = finding.units
    tools = sorted({u.claim.tool for u in units})
    if len(units) == 1:
        return []
    out: list[str] = []
    row = finding.row
    if finding.kind == "cve":
        cve = units[0].claim.cves[0]
        out.append(
            f"same {cve} on {units[0].host}:{units[0].claim.place.port}, "
            f"named by {', '.join(tools)}"
        )
    elif row is not None:
        ids = sorted(
            {
                f"{u.claim.tool} {u.claim.tool_id}"
                + (
                    f" {u.claim.variant}"
                    if u.claim.variant and u.member and u.member.variant
                    else ""
                )
                for u in units
            }
        )
        out.append(f"table row {row.id} ({row.name}): {', '.join(ids)}")
        kind = row.place
        first = units[0]
        place = first.claim.place
        if kind == "origin":
            out.append(f"same host {first.host} and port {place.port}")
        elif kind == "cookie":
            out.append(f"same host {first.host} and port {place.port}, same cookie {first.name!r}")
        elif kind == "url":
            out.append(f"same host {first.host} and port {place.port}, same path {place.path}")
        else:
            out.append(
                f"same host {first.host} and port {place.port}, same path {place.path}, "
                f"same parameter {first.name!r}"
            )
    else:
        first = units[0]
        out.append(
            f"the same {first.claim.tool} result {first.claim.tool_id} repeated at the same place"
        )
    out.extend(sorted({u.via for u in units if u.via}))
    return out


def match(
    claims: list[Claim], links: list[Link], table: Table, apart: set[frozenset[str]]
) -> Outcome:
    units, table_notes = _build_units(claims, table, links)
    for unit in units:
        _fill_keys(unit)
    matcher = _Matcher(units, apart)
    matcher.join_complete()
    matcher.join_cve()
    matcher.perhaps_incomplete()
    components: dict[int, list[Unit]] = defaultdict(list)
    for unit in units:
        components[matcher.sets.find(unit.index)].append(unit)
    findings: list[Finding] = []
    root_of: dict[int, Finding] = {}
    for root, members in components.items():
        kind = (
            "cve"
            if any(u.index in matcher.cve_joined for u in members)
            else ("table" if members[0].row and not members[0].guessed else "same-tool")
        )
        if len(members) == 1:
            kind = "single"
        row = next((u.row for u in members if u.row and not u.guessed), None)
        finding = Finding("", _finding_key(members, kind), row, kind, members)
        _severity(finding)
        finding.reasons = _reasons(finding)
        findings.append(finding)
        root_of[root] = finding
    _assign_ids(findings)
    perhaps = _perhaps_list(matcher, root_of)
    unplaced = sum(1 for u in units if u.host is None)
    return Outcome(findings, perhaps, unplaced, [*matcher.notes, *table_notes], _unmatched(units))


def _unmatched(units: list[Unit]) -> list[tuple[str, str, int]]:
    seen: dict[str, tuple[str, str]] = {}
    for unit in units:
        if unit.row is None or unit.guessed:
            seen.setdefault(unit.claim.ref, (unit.claim.tool, unit.claim.tool_id))
    counts = Counter(seen.values())
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [(tool, tool_id, count) for (tool, tool_id), count in ranked[:MAX_UNMATCHED]]


def _assign_ids(findings: list[Finding]) -> None:
    shared = Counter(f.key for f in findings)
    keyed = [
        (f, min(f"{u.fingerprint}{u.claim.place.text()}{u.claim.ref}" for u in f.units))
        for f in findings
    ]
    keyed.sort(key=lambda pair: (-severity_rank(pair[0].severity), pair[0].key, pair[1]))
    taken: set[str] = set()
    counters: Counter[str] = Counter()
    for finding, tie in keyed:
        seed = finding.key if shared[finding.key] == 1 else f"{finding.key}\x00{tie}"
        while True:
            counters[seed] += 1
            text = seed if counters[seed] == 1 else f"{seed}\x00{counters[seed]}"
            name = f"F-{hashlib.sha256(text.encode()).hexdigest()[:ID_LENGTH]}"
            if name not in taken:
                break
        finding.id = name
        taken.add(name)
    findings[:] = [finding for finding, _tie in keyed]


def _perhaps_list(matcher: _Matcher, root_of: dict[int, Finding]) -> list[Perhaps]:
    seen: dict[tuple[str, str], str] = {}
    for (a, b), reason in matcher.perhaps.items():
        fa = root_of[matcher.sets.find(a)]
        fb = root_of[matcher.sets.find(b)]
        if fa is fb:
            continue
        pair = tuple(sorted((fa.id, fb.id)))
        seen.setdefault((pair[0], pair[1]), reason)
    return [Perhaps(a, b, reason) for (a, b), reason in sorted(seen.items())]
