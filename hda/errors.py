"""Structured errors returned by every public HDA entry point.

Tools and library functions catch :class:`HdaError` and return :meth:`to_dict`
instead of letting ``ValueError`` escape. A bad input is ``status: ERROR``,
never a successful diagnosis.
"""

from __future__ import annotations

from typing import Any


class HdaError(Exception):
    """User input or environment problem with a stable ``code``."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        field: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.field is not None:
            body["field"] = self.field
        if self.details:
            body["details"] = self.details
        return {"status": "ERROR", "error": body}


def error_dict(
    code: str,
    message: str,
    *,
    field: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return HdaError(code, message, field=field, details=details).to_dict()
