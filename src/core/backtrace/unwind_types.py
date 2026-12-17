"""Bounded stack-unwinder types and budgets shared across ELF readers (pure)."""

from __future__ import annotations

from typing import Literal

Method = Literal[
    "seed", "ehabi", "cfi", "epilogue", "leaf", "frame-pointer", "exception"
]

MAX_CIE_COUNT = 4096
MAX_FDE_COUNT = 65536
MAX_CFI_OPCODES = 200_000
MAX_CFI_EXPRESSION_BYTES = 1024
MAX_CFI_EXPRESSION_STEPS = 4096
MAX_CFI_EXPRESSION_STACK = 64
MAX_CFI_EXPRESSION_READS = 32
MAX_CFI_EXPRESSION_READ_BYTES = 256
MAX_EHABI_OPCODES = 4096
MAX_STATE_DEPTH = 64
MAX_FRAMES = 64
MAX_FRAME_READ = 4096


class UnwindError(ValueError):
    """A bounded parse or unwind failure with a machine-readable reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason
