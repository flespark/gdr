"""Isolated differential fuzzing verification tier for pure core unwinding."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_ROOT = str(Path(__file__).resolve().parents[2] / "src")
if _SRC_ROOT not in sys.path:
    sys.path.insert(0, _SRC_ROOT)
