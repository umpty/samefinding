import ipaddress
from dataclasses import dataclass

MIN_SUFFIX = 4
ASCII_FIRST = 33
ASCII_LAST = 126

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _is_network(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


class ScopeError(Exception):
    pass


@dataclass(slots=True)
class Scope:
    names: set[str]
    suffixes: list[str]
    networks: list[IPNetwork]

    @classmethod
    def parse(cls, text: str) -> Scope:
        names: set[str] = set()
        suffixes: list[str] = []
        networks: list[IPNetwork] = []
        for number, line in enumerate(text.splitlines(), 1):
            entry = line.split("#", 1)[0].strip().lower()
            if not entry:
                continue
            if any(not ASCII_FIRST <= ord(c) <= ASCII_LAST for c in entry):
                raise ScopeError(
                    f"line {number}: an entry holds spaces or characters that are not plain ASCII"
                )
            if entry.startswith("*."):
                suffix = entry[1:].rstrip(".")
                if len(suffix) < MIN_SUFFIX or "*" in suffix:
                    raise ScopeError(f"line {number}: {entry!r} is not a usable wildcard")
                suffixes.append(suffix)
                continue
            if "://" in entry or ("/" in entry and not _is_network(entry)):
                raise ScopeError(
                    f"line {number}: {entry!r} must be a name, an address or a network, not a URL"
                )
            if ":" in entry and not _is_network(entry):
                raise ScopeError(f"line {number}: {entry!r} must not name a port")
            if "*" in entry:
                raise ScopeError(f"line {number}: only a leading '*.' is allowed")
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                names.add(entry.rstrip("."))
        if not names and not suffixes and not networks:
            raise ScopeError("the scope file lists no host")
        return cls(names, suffixes, networks)

    def allows(self, host: str | None) -> bool:
        if host is None:
            return False
        if host in self.names or any(host.endswith(s) for s in self.suffixes):
            return True
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(address in net for net in self.networks if net.version == address.version)
