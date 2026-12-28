import hashlib
from dataclasses import dataclass, field

from samefinding.limits import Limits
from samefinding.place import Place

SEVERITIES = ("info", "low", "medium", "high", "critical")
UNKNOWN = "unknown"
TOOLS = ("nuclei", "zap", "burp", "nmap")


def severity_rank(word: str) -> int:
    return SEVERITIES.index(word) if word in SEVERITIES else -1


@dataclass(frozen=True, slots=True)
class Claim:
    ref: str
    tool: str
    tool_id: str
    variant: str
    title: str
    place: Place
    where: str
    names: tuple[str, ...] = ()
    name_kind: str = "unknown"
    method: str = ""
    cves: tuple[str, ...] = ()
    severity: str = UNKNOWN
    severity_raw: str = ""
    state: str = "reported"
    evidence: str | None = None

    def fingerprint(self, name: str | None = None) -> str:
        parts = [
            self.tool,
            self.tool_id,
            self.variant,
            self.place.host or "",
            str(self.place.port or ""),
            self.place.path or "",
            name or "",
        ]
        return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class Link:
    name: str
    address: str


@dataclass(frozen=True, slots=True)
class Skip:
    ref: str
    reason: str
    fatal: bool = True


@dataclass(slots=True)
class Parsed:
    claims: list[Claim]
    links: list[Link] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class FileReport:
    number: int
    path: str
    tool: str
    size: int = 0
    sha256: str = ""
    results: int = 0
    skips: list[Skip] = field(default_factory=list)
    complete: bool = True
    note: str = ""


@dataclass(frozen=True, slots=True)
class Ctx:
    file_no: int
    limits: Limits
    keep: bool
