from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO
from xml.parsers import expat

from samefinding.limits import Limits


class ReadError(Exception):
    pass


@dataclass(slots=True)
class Node:
    tag: str
    attrs: dict[str, str]
    text: str = ""
    children: list[Node] = field(default_factory=list)
    records: int = 0
    overflow: bool = False

    def find(self, tag: str) -> Node | None:
        for child in self.children:
            if child.tag == tag:
                return child
        return None

    def findall(self, tag: str) -> list[Node]:
        return [child for child in self.children if child.tag == tag]

    def child_text(self, tag: str) -> str:
        child = self.find(tag)
        return child.text.strip() if child is not None else ""


@dataclass(slots=True)
class Event:
    kind: str
    node: Node
    ancestors: tuple[Node, ...]
    broken: str = ""


def _forbid(*_args: object) -> None:
    raise ReadError("the file declares an entity, which is refused")


def _forbid_external(*_args: object) -> bool:
    raise ReadError("the file refers to an external entity, which is refused")


@dataclass(frozen=True, slots=True)
class Spec:
    root: str
    records: frozenset[str]
    closes: frozenset[str] = frozenset()
    keep: frozenset[str] = frozenset()


class _Builder:
    def __init__(self, spec: Spec, limits: Limits) -> None:
        self.records = spec.records
        self.closes = spec.closes
        self.keep = spec.keep
        self.limits = limits
        self.stack: list[Node] = []
        self.record_depth: int | None = None
        self.nodes_in_record = 0
        self.too_large = False
        self.root: str | None = None
        self.events: list[Event] = []
        self.parser = expat.ParserCreate()
        self.parser.buffer_text = True
        self.parser.buffer_size = 1 << 16
        self.parser.StartElementHandler = self.start
        self.parser.EndElementHandler = self.end
        self.parser.CharacterDataHandler = self.chars
        self.parser.EntityDeclHandler = _forbid
        self.parser.UnparsedEntityDeclHandler = _forbid
        self.parser.ExternalEntityRefHandler = _forbid_external
        self.parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def start(self, tag: str, attrs: dict[str, str]) -> None:
        depth = len(self.stack)
        if depth >= self.limits.max_depth:
            raise ReadError("elements are nested too deep")
        if self.root is None:
            self.root = tag
        clean = {key: value[: self.limits.max_text_chars] for key, value in attrs.items()}
        node = Node(tag, clean)
        if self.record_depth is None and tag in self.records:
            self.record_depth = depth
            self.nodes_in_record = 0
            self.too_large = False
        if self.record_depth is not None:
            self.nodes_in_record += 1
            if self.nodes_in_record > self.limits.max_nodes_per_record:
                self.too_large = True
        self.stack.append(node)

    def chars(self, data: str) -> None:
        node = self.stack[-1]
        room = self.limits.max_text_chars - len(node.text)
        if room <= 0:
            node.overflow = True
            return
        node.text += data[:room]
        if len(data) > room:
            node.overflow = True

    def end(self, tag: str) -> None:
        node = self.stack.pop()
        parent = self.stack[-1] if self.stack else None
        depth = len(self.stack)
        if self.record_depth is not None and depth >= self.record_depth:
            if depth > self.record_depth:
                if parent is not None and not self.too_large:
                    parent.children.append(node)
                return
            self.emit(node, "record")
            self.record_depth = None
            return
        if tag in self.closes:
            self.emit(node, "close")
        if parent is not None and (not node.children or tag in self.keep):
            if len(parent.children) < self.limits.max_children_kept:
                parent.children.append(node)
            else:
                parent.overflow = True

    def emit(self, node: Node, kind: str) -> None:
        broken = "this record has too many elements" if self.too_large else ""
        self.events.append(Event(kind, node, tuple(self.stack), broken))
        if kind == "record":
            for ancestor in self.stack:
                ancestor.records += 1


def stream(handle: BinaryIO, spec: Spec, limits: Limits) -> Iterator[Event]:
    builder = _Builder(spec, limits)
    total = 0
    while True:
        chunk = handle.read(1 << 20)
        total += len(chunk)
        if total > limits.max_file_bytes:
            raise ReadError(f"the file is larger than the limit of {limits.max_file_bytes} bytes")
        try:
            builder.parser.Parse(chunk, not chunk)
        except LookupError as error:
            raise ReadError(f"not well formed XML: {error}") from error
        except expat.ExpatError as error:
            reason = expat.ErrorString(error.code)
            raise ReadError(f"not well formed XML: {reason} at line {error.lineno}") from error
        if builder.root is not None and builder.root != spec.root:
            raise ReadError(f"the root element is {builder.root[:40]!r}, not {spec.root}")
        yield from builder.events
        builder.events.clear()
        if not chunk:
            break
    if builder.root is None:
        raise ReadError("the file holds no XML element")
