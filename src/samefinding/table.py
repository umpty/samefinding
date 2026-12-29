import tomllib
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from samefinding.fileio import InputError, read_small
from samefinding.model import TOOLS

PLACES = ("origin", "cookie", "url", "param")
STRENGTHS = ("same", "perhaps")
SOURCES = ("run", "documentation")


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


@dataclass(frozen=True, slots=True)
class Row:
    id: str
    name: str
    place: str
    members: tuple[Member, ...]
    source: str = "documentation"


UNKNOWN_VARIANT = (
    "the report gives no alert reference, so which variant of this rule it is cannot be told"
)


class Table:
    def __init__(self, rows: list[Row], version: int) -> None:
        self.rows = rows
        self.version = version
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

    def lookup(
        self, tool: str, tool_id: str, variant: str, title: str = ""
    ) -> tuple[Row, Member] | None:
        if variant:
            return self._exact.get((tool, tool_id, variant))
        found = self._any.get((tool, tool_id))
        if found:
            return found
        titled = self._titles.get((tool, tool_id, title.strip().lower()))
        if titled:
            return titled
        row = self._varied.get((tool, tool_id))
        if row is None:
            return None
        return row, Member(tool, tool_id, "", "perhaps", UNKNOWN_VARIANT)

    def extended(self, rows: list[Row]) -> Table:
        return Table([*self.rows, *rows], self.version)


def _member(raw: object, row_id: str) -> Member:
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
    return Member(
        tool, tool_id, str(raw.get("variant", "")), strength, why, str(raw.get("title", ""))
    )


def parse(text: str) -> tuple[list[Row], int]:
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
        members = tuple(_member(m, row_id) for m in raw.get("member", []))
        if len({m.tool for m in members}) < 1 or not members:
            raise TableError(f"row {row_id} has no members")
        source = str(raw.get("source", "documentation"))
        if source not in SOURCES:
            raise TableError(f"row {row_id}: source is run or documentation")
        rows.append(Row(row_id, name, place, members, source))
    return rows, int(data.get("version", 0))


def load_default() -> Table:
    rows, version = parse(
        files("samefinding").joinpath("weaknesses.toml").read_text(encoding="utf-8")
    )
    return Table(rows, version)


def load_with(extra: Path | None) -> Table:
    table = load_default()
    if extra is None:
        return table
    try:
        text = read_small(extra)
    except InputError as error:
        raise TableError(f"cannot read the table: {error}") from error
    rows, _version = parse(text)
    return table.extended(rows)
