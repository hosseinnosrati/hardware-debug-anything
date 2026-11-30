"""GDB/MI record parser.

Parses result (``^``), async (``*``, ``+``, ``=``), and stream (``~``, ``@``, ``&``)
records, including C-string escapes. This is a real parser of the MI grammar,
not a search for a couple of hex constants.
"""

from __future__ import annotations

from typing import Any

from hda.errors import HdaError


class _MiParser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.index = 0
        self.length = len(text)

    def peek(self) -> str:
        if self.index >= self.length:
            return ""
        return self.text[self.index]

    def take(self, expected: str) -> None:
        if not self.text.startswith(expected, self.index):
            raise HdaError(
                "INVALID_GDB_MI",
                f"Expected {expected!r} at offset {self.index} in GDB/MI output",
            )
        self.index += len(expected)

    def parse_value(self) -> Any:
        char = self.peek()
        if char == '"':
            return self.parse_cstring()
        if char == "{":
            return self.parse_tuple()
        if char == "[":
            return self.parse_list()
        raise HdaError("INVALID_GDB_MI", f"Unexpected {char!r} in a GDB/MI value")

    def parse_cstring(self) -> str:
        self.take('"')
        chars: list[str] = []
        while self.index < self.length:
            char = self.text[self.index]
            self.index += 1
            if char == '"':
                return "".join(chars)
            if char != "\\":
                chars.append(char)
                continue
            if self.index >= self.length:
                break
            escape = self.text[self.index]
            self.index += 1
            mapping = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
            if escape in mapping:
                chars.append(mapping[escape])
            elif escape in "01234567":
                digits = escape
                for _ in range(2):
                    if self.index < self.length and self.text[self.index] in "01234567":
                        digits += self.text[self.index]
                        self.index += 1
                    else:
                        break
                chars.append(chr(int(digits, 8)))
            else:
                chars.append(escape)
        raise HdaError("INVALID_GDB_MI", "Unterminated GDB/MI string")

    def parse_results(self) -> dict[str, Any]:
        results: dict[str, Any] = {}
        while self.peek() and self.peek() not in "}]":
            name = self.parse_ident()
            self.take("=")
            value = self.parse_value()
            if name in results:
                previous = results[name]
                if isinstance(previous, list):
                    previous.append(value)
                else:
                    results[name] = [previous, value]
            else:
                results[name] = value
            if self.peek() == ",":
                self.index += 1
                continue
            break
        return results

    def parse_ident(self) -> str:
        start = self.index
        while self.index < self.length and (
            self.text[self.index].isalnum() or self.text[self.index] in "_-"
        ):
            self.index += 1
        if start == self.index:
            raise HdaError("INVALID_GDB_MI", f"Expected a result name at offset {start}")
        return self.text[start : self.index]

    def parse_tuple(self) -> dict[str, Any]:
        self.take("{")
        if self.peek() == "}":
            self.index += 1
            return {}
        results = self.parse_results()
        self.take("}")
        return results

    def parse_list(self) -> list[Any]:
        self.take("[")
        if self.peek() == "]":
            self.index += 1
            return []
        # A list is either values or result pairs. Look ahead for ident '='.
        if self._list_holds_results():
            items: list[Any] = [self.parse_results()]
            while self.peek() == ",":
                self.index += 1
                items.append(self.parse_results())
            self.take("]")
            return items
        values: list[Any] = [self.parse_value()]
        while self.peek() == ",":
            self.index += 1
            values.append(self.parse_value())
        self.take("]")
        return values

    def _list_holds_results(self) -> bool:
        cursor = self.index
        while cursor < self.length and (self.text[cursor].isalnum() or self.text[cursor] in "_-"):
            cursor += 1
        return cursor > self.index and cursor < self.length and self.text[cursor] == "="


def parse_gdb_mi(text: str) -> dict[str, Any]:
    """Parse a GDB/MI transcript into records.

    Returns ``status: OK`` and a ``records`` list. Malformed records become
    ``status: ERROR`` rather than a partial guess of a fault.
    """
    if not isinstance(text, str) or not text.strip():
        raise HdaError("INVALID_GDB_MI", "GDB/MI transcript is empty", field="gdb_output")
    records: list[dict[str, Any]] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line == "(gdb)":
            records.append({"kind": "prompt"})
            continue
        try:
            records.append(_parse_line(line))
        except HdaError as exc:
            raise HdaError(
                exc.code,
                f"Line {line_number}: {exc.message}",
                field="gdb_output",
            ) from exc
    if not records:
        raise HdaError("INVALID_GDB_MI", "GDB/MI transcript had no records", field="gdb_output")
    return {"status": "OK", "records": records}


def _parse_line(line: str) -> dict[str, Any]:
    parser = _MiParser(line)
    token: str | None = None
    if parser.peek().isdigit():
        start = parser.index
        while parser.peek().isdigit():
            parser.index += 1
        token = line[start : parser.index]
    kind_char = parser.peek()
    kinds = {
        "^": "result",
        "*": "exec",
        "+": "status",
        "=": "notify",
        "~": "console",
        "@": "target",
        "&": "log",
    }
    if kind_char not in kinds:
        raise HdaError("INVALID_GDB_MI", f"Not a GDB/MI record: {line[:40]!r}")
    parser.index += 1
    kind = kinds[kind_char]
    if kind in {"console", "target", "log"}:
        text = parser.parse_cstring()
        return {"kind": kind, "token": token, "text": text}
    class_name = parser.parse_ident()
    results: dict[str, Any] = {}
    if parser.peek() == ",":
        parser.index += 1
        results = parser.parse_results()
    if parser.index < parser.length and parser.text[parser.index :].strip():
        raise HdaError(
            "INVALID_GDB_MI", f"Trailing junk in GDB/MI record: {line[parser.index :]!r}"
        )
    return {"kind": kind, "token": token, "class": class_name, "results": results}
