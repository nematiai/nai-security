"""Automated account response: score accounts, then alert on or lock them behind guardrails."""

from .events import account_flagged
from .hooks import evaluate_account

__all__ = ['account_flagged', 'evaluate_account']
