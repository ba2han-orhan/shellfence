"""shellfence: pre-execution security gate and adversarial benchmark for AI coding agents."""

from .policy import Decision, Policy, evaluate_command, evaluate_file_access
from .secrets import Finding, redact_text, scan_text

__all__ = [
    "Decision",
    "Finding",
    "Policy",
    "evaluate_command",
    "evaluate_file_access",
    "redact_text",
    "scan_text",
]
__version__ = "0.1.0"
