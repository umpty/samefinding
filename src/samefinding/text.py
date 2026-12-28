_HEX = "0123456789abcdef"
PRINTABLE_FIRST = 0x20
PRINTABLE_END = 0x7F
BYTE_END = 0x100
BMP_END = 0x10000


def safe(text: str, limit: int = 300) -> str:
    out: list[str] = []
    for char in text[:limit]:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif PRINTABLE_FIRST <= code < PRINTABLE_END:
            out.append(char)
        elif code < BYTE_END:
            out.append(f"\\x{_HEX[code >> 4]}{_HEX[code & 15]}")
        elif code < BMP_END:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out) + ("..." if len(text) > limit else "")


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit]
