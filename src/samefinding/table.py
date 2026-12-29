import tomllib
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from samefinding.fileio import InputError, read_small
from samefinding.model import TOOLS

PLACES = ("origin", "cookie", "url", "param")
STRENGTHS = ("same", "perhaps")
SOURCES = ("run", "documentation")
TITLE = "title:"
SEPARATORS = ("method", "query")
DEFAULT_SEPARATORS = {
    "origin": (),
    "cookie": (),
    "url": ("query",),
    "param": ("method", "query"),
}


class TableError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class Member:
    tool: str
    tool_id: str
    variant: str
    strength: str
    why: str
    title: str = ""
    guess: bool = False


@dataclass(frozen=True, slots=True)
class Row:
    id: str
    name: str
    place: str
    members: tuple[Member, ...]
    source: str = "documentation"
    separate_by: tuple[str, ...] = ()


UNKNOWN_VARIANT = (
    "the report gives no alert reference, so which variant of this rule it is cannot be told"
)


class Table:
    def __init__(
        self, rows: list[Row], version: int, unknown: frozenset[tuple[str, str, str]] = frozenset()
    ) -> None:
        self.rows = rows
        self.version = version
        self.unknown = unknown
        self.unknown_titles = {
            (tool, tool_id, name.removeprefix(TITLE))
            for tool, tool_id, name in unknown
            if name.startswith(TITLE)
        }
        self._rows_of: dict[tuple[str, str], set[str]] = {}
        self._exact: dict[tuple[str, str, str], tuple[Row, Member]] = {}
        self._any: dict[tuple[str, str], tuple[Row, Member]] = {}
        self._titles: dict[tuple[str, str, str], tuple[Row, Member]] = {}
        self._varied: dict[tuple[str, str], Row] = {}
        self._ids: set[str] = set()
        for row in rows:
            self._add(row)

    def _add(self, row: Row) -> None:
        if row.id in self._ids:
            raise TableError(f"row {row.id} is defined twice")
        self._ids.add(row.id)
        for member in row.members:
            self._rows_of.setdefault((member.tool, member.tool_id), set()).add(row.id)
            key = (member.tool, member.tool_id, member.variant)
            if member.variant:
                if key in self._exact:
                    raise TableError(
                        f"{member.tool} {member.tool_id} {member.variant} is in two rows"
                    )
                self._exact[key] = (row, member)
                self._varied.setdefault((member.tool, member.tool_id), row)
                if member.title:
                    self._titles[(member.tool, member.tool_id, member.title.lower())] = (
                        row,
                        member,
                    )
            else:
                short = (member.tool, member.tool_id)
                if short in self._any:
                    raise TableError(f"{member.tool} {member.tool_id} is in two rows")
                self._any[short] = (row, member)

    def knows(self, tool: str, tool_id: str) -> bool:
        return (tool, tool_id) in self._rows_of

    def named_unknown(self, tool: str, tool_id: str, variant: str, title: str) -> bool:
        if variant:
            return (tool, tool_id, variant) in self.unknown
        return (tool, tool_id, title.strip().lower()) in self.unknown_titles

    def lookup(
        self, tool: str, tool_id: str, variant: str, title: str = ""
    ) -> tuple[Row, Member] | None:
        if variant:
            exact = self._exact.get((tool, tool_id, variant))
            if exact or (tool, tool_id, variant) in self.unknown:
                return exact
            return self._doubt(tool, tool_id, f"the variant {variant} is not in the table")
        found = self._any.get((tool, tool_id))
        if found:
            return found
        titled = self._titles.get((tool, tool_id, title.strip().lower()))
        if titled or (tool, tool_id, title.strip().lower()) in self.unknown_titles:
            return titled
        return self._doubt(tool, tool_id, UNKNOWN_VARIANT)

    def _doubt(self, tool: str, tool_id: str, why: str) -> tuple[Row, Member] | None:
        ids = self._rows_of.get((tool, tool_id), set())
        if len(ids) != 1:
            return None
        row = next(r for r in self.rows if r.id in ids)
        return row, Member(tool, tool_id, "", "perhaps", why, guess=True)

    def extended(self, rows: list[Row], unknown: frozenset[tuple[str, str, str]]) -> Table:
        return Table([*self.rows, *rows], self.version, self.unknown | unknown)


def _members(raw: object, row_id: str) -> list[Member]:
    if not isinstance(raw, dict):
        raise TableError(f"row {row_id}: a member is not a table")
    tool = str(raw.get("tool", ""))
    tool_id = str(raw.get("id", ""))
    strength = str(raw.get("strength", "same"))
    if tool not in TOOLS or not tool_id or strength not in STRENGTHS:
        raise TableError(
            f"row {row_id}: member {raw!r} needs a known tool, an id and strength same or perhaps"
        )
    why = str(raw.get("why", ""))
    if strength == "perhaps" and not why:
        raise TableError(f"row {row_id}: member {tool} {tool_id} is only a perhaps and needs a why")
    title = str(raw.get("title", ""))
    names = [str(v) for v in raw.get("variants", [])] or [str(raw.get("variant", ""))]
    return [Member(tool, tool_id, name, strength, why, title) for name in names]


def _unknown(raw: object) -> set[tuple[str, str, str]]:
    if not isinstance(raw, dict):
        raise TableError("an unknown entry is not a table")
    tool, tool_id = str(raw.get("tool", "")), str(raw.get("id", ""))
    variants = [str(v) for v in raw.get("variants", [])]
    titles = [str(v).lower() for v in raw.get("titles", [])]
    if tool not in TOOLS or not tool_id or not variants:
        raise TableError(f"unknown entry {raw!r} needs a known tool, an id and variants")
    return {(tool, tool_id, v) for v in variants} | {(tool, tool_id, TITLE + v) for v in titles}


def parse(text: str) -> tuple[list[Row], int]:
    rows, version, _unknown_variants = parse_all(text)
    return rows, version


def parse_all(text: str) -> tuple[list[Row], int, frozenset[tuple[str, str, str]]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise TableError(f"the table is not valid TOML: {error}") from error
    rows = []
    for raw in data.get("row", []):
        row_id = str(raw.get("id", ""))
        place = str(raw.get("place", ""))
        name = str(raw.get("name", ""))
        if not row_id or not name or place not in PLACES:
            raise TableError(
                f"row {row_id or '?'} needs an id, a name and a place of {', '.join(PLACES)}"
            )
        members = tuple(
            m for raw_member in raw.get("member", []) for m in _members(raw_member, row_id)
        )
        if len({m.tool for m in members}) < 1 or not members:
            raise TableError(f"row {row_id} has no members")
        source = str(raw.get("source", "documentation"))
        if source not in SOURCES:
            raise TableError(f"row {row_id}: source is run or documentation")
        separate = tuple(str(v) for v in raw.get("separate_by", DEFAULT_SEPARATORS[place]))
        if any(v not in SEPARATORS for v in separate):
            raise TableError(f"row {row_id}: separate_by holds {' and '.join(SEPARATORS)} only")
        rows.append(Row(row_id, name, place, members, source, separate))
    unknown: set[tuple[str, str, str]] = set()
    for raw_unknown in data.get("unknown", []):
        unknown |= _unknown(raw_unknown)
    return rows, int(data.get("version", 0)), frozenset(unknown)


def load_default() -> Table:
    rows, version, unknown = parse_all(
        files("samefinding").joinpath("weaknesses.toml").read_text(encoding="utf-8")
    )
    return Table(rows, version, unknown)


def load_with(extra: Path | None) -> Table:
    table = load_default()
    if extra is None:
        return table
    try:
        text = read_small(extra)
    except InputError as error:
        raise TableError(f"cannot read the table: {error}") from error
    rows, _version, unknown = parse_all(text)
    return table.extended(rows, unknown)
