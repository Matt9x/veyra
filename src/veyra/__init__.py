"""Veyra — A Research Harness for Verifiable Autonomous Agents."""

from __future__ import annotations

from veyra.harness import get_package_inventory, run_doctor
from veyra.study import run_reliability_study

__version__ = "0.1.0rc1"
BRAND_NAME = "Veyra"
TAGLINE = "Autonomy, grounded in evidence."

__all__ = [
    "BRAND_NAME",
    "TAGLINE",
    "__version__",
    "get_package_inventory",
    "run_doctor",
    "run_reliability_study",
]
