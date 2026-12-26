"""Validation for half-open IDB address ranges."""
from __future__ import annotations

import ida_idaapi

from .errors import IDAError, IDAErrorKind


def validate_range(start: int, end: int, *, label: str = "address") -> None:
    if not 0 <= start < end <= ida_idaapi.BADADDR:
        raise IDAError(
            f"Invalid {label} range. Expected 0 <= start < end <= BADADDR",
            IDAErrorKind.INVALID_INPUT,
        )
