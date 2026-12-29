import re

from samefinding.limits import Limits
from samefinding.model import SEVERITIES, UNKNOWN
from samefinding.place import parse_place

CVE = re.compile(r"\bCVE[-_]?(\d{4})[-_](\d{4,7})\b", re.IGNORECASE)
_ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
_BURP_RISK = {"information": "info", "low": "low", "medium": "medium", "high": "high"}


_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~:@\[\]()/?{}<>, -]{1,100}$")
MAX_ADDRESS = 2000


def _address(text: str) -> str:
    if text.startswith("//"):
        place = parse_place(text[2:], Limits())
        return place.origin_text() + (place.path or "") if place.host else ""
    if "://" in text:
        place = parse_place(text, Limits())
        return place.origin_text() + (place.path or "") if place.host else ""
    path = text.split("?", 1)[0].split("#", 1)[0]
    path = "/".join(part.split(";", 1)[0] for part in path.split("/"))
    return path if _NAME.match(path) else ""


def clean_name(text: str) -> str:
    stripped = text.strip()
    if len(stripped) <= MAX_ADDRESS and ("://" in stripped or stripped.startswith(("//", "/"))):
        return _address(stripped)
    head = stripped.split("=", 1)[0].split(";", 1)[0].strip()
    return head if _NAME.match(head) else ""


def as_dict(value: object) -> dict[str, object]:
    return {str(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def as_list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def as_str(value: object, limit: int = 2000) -> str:
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""


def str_list(value: object, limits: Limits) -> tuple[str, ...]:
    items = [value] if isinstance(value, str) else as_list(value)
    out = [as_str(item, limits.max_name_chars) for item in items[: limits.max_names_per_result]]
    return tuple(item for item in out if item)


def cves_in(*texts: str) -> tuple[str, ...]:
    found: dict[str, None] = {}
    for text in texts:
        for match in CVE.finditer(text):
            found[f"CVE-{match.group(1)}-{match.group(2)}"] = None
    return tuple(found)


def nuclei_severity(word: str) -> str:
    word = word.strip().lower()
    return word if word in SEVERITIES else UNKNOWN


def zap_severity(code: str) -> str:
    return _ZAP_RISK.get(code.strip(), UNKNOWN)


def burp_severity(word: str) -> str:
    return _BURP_RISK.get(word.strip().lower(), UNKNOWN)
