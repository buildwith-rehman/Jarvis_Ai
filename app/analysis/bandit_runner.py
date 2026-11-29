"""Bandit runner entry point sharing the independent, fail-closed analysis."""
from app.analysis.ruff_runner import analyze as _analyze


def analyze(ctx_or_path, repo_path=None, *, timeout: int = 60):
    return _analyze(ctx_or_path, repo_path, timeout=timeout)
