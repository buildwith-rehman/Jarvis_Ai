"""Safety policy and repository text scanning."""

from .injection import Hit, scan_repository, scan_text
from .policy import evaluate_changes, evaluate_plan
from .protected import PROTECTED_RULES, is_protected, normalize

__all__ = [
    "PROTECTED_RULES",
    "Hit",
    "evaluate_changes",
    "evaluate_plan",
    "is_protected",
    "normalize",
    "scan_repository",
    "scan_text",
]
