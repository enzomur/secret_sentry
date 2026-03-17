"""
SecretSentry - Hygiene score tracker
Tracks secret detection history and computes a hygiene score.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from .detector import SecretMatch, Severity


SCORE_FILE = Path.home() / ".secretsentry" / "history.json"

SEVERITY_PENALTY = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 2,
}


@dataclass
class ScanEvent:
    """A recorded scan event."""
    timestamp: float
    repo: str
    total_secrets: int
    critical: int
    high: int
    medium: int
    low: int
    penalty: int
    blocked: bool  # Was the commit blocked?


@dataclass
class ScoreResult:
    """Hygiene score computation result."""
    score: int
    grade: str
    scans: int
    total_findings: int
    penalty: int = 0

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "score": self.score,
            "grade": self.grade,
            "scans": self.scans,
            "total_findings": self.total_findings,
            "penalty": self.penalty,
        }


def _ensure_score_dir() -> None:
    """Ensure the score directory exists."""
    SCORE_FILE.parent.mkdir(parents=True, exist_ok=True)


def _load_history() -> list[dict]:
    """Load scan history from file."""
    if not SCORE_FILE.exists():
        return []

    try:
        content = SCORE_FILE.read_text(encoding="utf-8")
        data = json.loads(content)
        if not isinstance(data, list):
            return []
        return data
    except (json.JSONDecodeError, OSError):
        return []


def _save_history(history: list[dict]) -> None:
    """Save scan history to file."""
    _ensure_score_dir()
    try:
        SCORE_FILE.write_text(json.dumps(history, indent=2), encoding="utf-8")
    except OSError:
        pass  # Silently fail if we can't write


def record_scan(
    matches: list[SecretMatch],
    repo: str,
    blocked: bool,
) -> ScanEvent:
    """
    Record a scan event to history.

    Args:
        matches: List of secrets found
        repo: Repository path
        blocked: Whether the commit was blocked

    Returns:
        The recorded ScanEvent
    """
    by_sev = {s: 0 for s in Severity}
    for m in matches:
        by_sev[m.severity] += 1

    penalty = sum(SEVERITY_PENALTY[s] * count for s, count in by_sev.items())

    event = ScanEvent(
        timestamp=time.time(),
        repo=repo,
        total_secrets=len(matches),
        critical=by_sev[Severity.CRITICAL],
        high=by_sev[Severity.HIGH],
        medium=by_sev[Severity.MEDIUM],
        low=by_sev[Severity.LOW],
        penalty=penalty,
        blocked=blocked,
    )

    history = _load_history()
    history.append(asdict(event))
    # Keep last 500 events
    _save_history(history[-500:])

    return event


def compute_score(repo: Optional[str] = None) -> ScoreResult:
    """
    Compute hygiene score (0-100) based on recent scan history.

    Higher scores = cleaner history.

    Args:
        repo: Optional repository path to filter by

    Returns:
        ScoreResult with score, grade, and statistics
    """
    history = _load_history()

    if repo:
        history = [e for e in history if e.get("repo") == repo]

    # Only last 30 days
    cutoff = time.time() - 30 * 86400
    recent = [e for e in history if e.get("timestamp", 0) >= cutoff]

    if not recent:
        return ScoreResult(score=100, grade="A+", scans=0, total_findings=0, penalty=0)

    total_penalty = sum(e.get("penalty", 0) for e in recent)
    total_secrets = sum(e.get("total_secrets", 0) for e in recent)
    scans = len(recent)

    # Score decay: penalty reduces score, capped at 0
    raw = max(0, 100 - total_penalty)
    score = round(raw)

    grade = _score_to_grade(score)

    return ScoreResult(
        score=score,
        grade=grade,
        scans=scans,
        total_findings=total_secrets,
        penalty=total_penalty,
    )


def _score_to_grade(score: int) -> str:
    """Convert numeric score to letter grade."""
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def print_score(
    repo: Optional[str] = None,
    use_color: bool = True,
) -> ScoreResult:
    """
    Print the hygiene score report.

    Args:
        repo: Optional repository path to filter by
        use_color: Whether to use ANSI colors

    Returns:
        ScoreResult
    """
    result = compute_score(repo)

    # Color selection
    if result.grade in ("A+", "A"):
        grade_color = "\033[92m"  # Green
    elif result.grade == "B":
        grade_color = "\033[93m"  # Yellow
    else:
        grade_color = "\033[91m"  # Red

    RESET = "\033[0m"
    BOLD = "\033[1m"

    separator = "-" * 40

    if use_color:
        print(f"""
{BOLD}Secret Hygiene Report (last 30 days){RESET}
{separator}
  Score:    {grade_color}{BOLD}{result.score}/100  [{result.grade}]{RESET}
  Scans:    {result.scans}
  Findings: {result.total_findings}
  Penalty:  -{result.penalty} pts
{separator}
""")
    else:
        print(f"""
Secret Hygiene Report (last 30 days)
{separator}
  Score:    {result.score}/100  [{result.grade}]
  Scans:    {result.scans}
  Findings: {result.total_findings}
  Penalty:  -{result.penalty} pts
{separator}
""")

    return result


def clear_history(repo: Optional[str] = None) -> int:
    """
    Clear scan history.

    Args:
        repo: Optional repository path to clear (None = clear all)

    Returns:
        Number of events cleared
    """
    if repo is None:
        # Clear all
        if SCORE_FILE.exists():
            history = _load_history()
            count = len(history)
            SCORE_FILE.unlink()
            return count
        return 0

    # Clear specific repo
    history = _load_history()
    original_count = len(history)
    filtered = [e for e in history if e.get("repo") != repo]
    _save_history(filtered)
    return original_count - len(filtered)
