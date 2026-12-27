"""Hash consecutive decoded instructions together, skipping gaps and data."""
from __future__ import annotations

import hashlib

from ..errors import IDAError
from ..memory import read_instruction


class InstructionDigest:
    def __init__(self):
        self.digest = hashlib.sha256()
        self.size = 0
        self.valid = True
        self.start = self.end = 0

    def append(self, ea: int, units: int) -> None:
        if self.end != ea:
            self.flush()
            self.start = ea
        self.end = ea + units

    def flush(self) -> None:
        if self.valid and self.end > self.start:
            try:
                raw = read_instruction(self.start, self.end - self.start)
            except IDAError:
                self.valid = False
            else:
                self.digest.update(raw)
                self.size += len(raw)
        self.start = self.end
