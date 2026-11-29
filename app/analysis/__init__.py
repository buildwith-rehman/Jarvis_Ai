"""Ruff and Bandit analysis adapters."""
from app.analysis.ruff_runner import analyze


class RuffBanditAnalyzer:
    def analyze(self, ctx, repo_path: str):
        return analyze(ctx, repo_path)


__all__ = ["RuffBanditAnalyzer", "analyze"]
