import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

from samefinding.limits import Limits

MAX_QUERY_NAME = 100
MAX_PORT = 65535
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ssh": 22}
_UNRESERVED = re.compile(r"%([0-9A-Fa-f]{2})")
_CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")
_HOST_NAME = re.compile(r"^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$")


@dataclass(frozen=True, slots=True)
class Place:
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    path: str | None = None
    params: tuple[str, ...] = ()

    @property
    def is_ip(self) -> bool:
        return self.host is not None and is_ip(self.host)

    def origin_text(self) -> str:
        if self.host is None:
            return "unknown place"
        host = f"[{self.host}]" if ":" in self.host else self.host
        scheme = f"{self.scheme}://" if self.scheme else ""
        port = (
            f":{self.port}"
            if self.port is not None and self.port != DEFAULT_PORTS.get(self.scheme or "")
            else ""
        )
        return f"{scheme}{host}{port}"

    def text(self) -> str:
        return self.origin_text() + (self.path or "")


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _decode_unreserved(path: str) -> str:
    def fix(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        char = chr(code)
        if char.isascii() and (char.isalnum() or char in "-._~"):
            return char
        return "%" + match.group(1).upper()

    return _UNRESERVED.sub(fix, path)


def _host_of(parts: SplitResult) -> str | None:
    try:
        raw = parts.hostname
    except ValueError:
        return None
    if not raw:
        return None
    raw = raw.rstrip(".").lower()
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.split("%", 1)[0]))
    except ValueError:
        pass
    try:
        raw = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return raw if _HOST_NAME.match(raw) else None


def _query_names(query: str) -> tuple[str, ...]:
    names = set()
    for piece in query.split("&"):
        name = piece.split("=", 1)[0]
        if name and len(name) <= MAX_QUERY_NAME and not _CONTROL.search(name):
            names.add(name)
    return tuple(sorted(names))[:50]


def parse_place(raw: str | None, limits: Limits, *, with_path: bool = True) -> Place:
    if raw is None:
        return Place()
    text = raw.strip()
    if not text or len(text) > limits.max_location_chars or _CONTROL.search(text):
        return Place()
    explicit_scheme = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text) is not None
    try:
        parts = urlsplit(text if explicit_scheme else "//" + text)
        port = parts.port
    except ValueError:
        return Place()
    host = _host_of(parts)
    if host is None:
        return Place()
    scheme = parts.scheme.lower() if explicit_scheme else None
    if port is None and scheme is not None:
        port = DEFAULT_PORTS.get(scheme)
    path = None
    if with_path and (explicit_scheme or parts.path):
        path = _decode_unreserved(parts.path) or "/"
    return Place(scheme, host, port, path, _query_names(parts.query))
