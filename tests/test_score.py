"""Tests for SecretSentry hygiene score."""

import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from secretsentry.detector import SecretMatch, Severity


class TestScoreComputation:
    """Test score computation logic."""

    def test_perfect_score_no_history(self):
        """Test perfect score with no scan history."""
        from secretsentry.score import compute_score

        with patch("secretsentry.score._load_history", return_value=[]):
            result = compute_score()

        assert result.score == 100
        assert result.grade == "A+"
        assert result.scans == 0

    def test_score_with_findings(self):
        """Test score decreases with findings."""
        from secretsentry.score import compute_score

        history = [
            {
                "timestamp": time.time(),
                "repo": "/test/repo",
                "total_secrets": 1,
                "critical": 1,
                "high": 0,
                "medium": 0,
                "low": 0,
                "penalty": 25,  # CRITICAL penalty
                "blocked": True,
            }
        ]

        with patch("secretsentry.score._load_history", return_value=history):
            result = compute_score()

        assert result.score == 75  # 100 - 25
        assert result.grade == "C"
        assert result.scans == 1

    def test_score_repo_filter(self):
        """Test score filters by repository."""
        from secretsentry.score import compute_score

        history = [
            {
                "timestamp": time.time(),
                "repo": "/repo1",
                "total_secrets": 1,
                "critical": 1,
                "high": 0,
                "medium": 0,
                "low": 0,
                "penalty": 25,
                "blocked": True,
            },
            {
                "timestamp": time.time(),
                "repo": "/repo2",
                "total_secrets": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "penalty": 0,
                "blocked": False,
            },
        ]

        with patch("secretsentry.score._load_history", return_value=history):
            result1 = compute_score(repo="/repo1")
            result2 = compute_score(repo="/repo2")

        assert result1.score == 75
        assert result2.score == 100

    def test_score_ignores_old_history(self):
        """Test score only considers last 30 days."""
        from secretsentry.score import compute_score

        old_timestamp = time.time() - 40 * 86400  # 40 days ago

        history = [
            {
                "timestamp": old_timestamp,
                "repo": "/test/repo",
                "total_secrets": 10,
                "critical": 10,
                "high": 0,
                "medium": 0,
                "low": 0,
                "penalty": 250,
                "blocked": True,
            }
        ]

        with patch("secretsentry.score._load_history", return_value=history):
            result = compute_score()

        assert result.score == 100  # Old history ignored


class TestGrading:
    """Test grade assignment."""

    def test_grade_boundaries(self):
        """Test grade boundaries."""
        from secretsentry.score import _score_to_grade

        assert _score_to_grade(100) == "A+"
        assert _score_to_grade(95) == "A+"
        assert _score_to_grade(94) == "A"
        assert _score_to_grade(90) == "A"
        assert _score_to_grade(89) == "B"
        assert _score_to_grade(80) == "B"
        assert _score_to_grade(79) == "C"
        assert _score_to_grade(70) == "C"
        assert _score_to_grade(69) == "D"
        assert _score_to_grade(60) == "D"
        assert _score_to_grade(59) == "F"
        assert _score_to_grade(0) == "F"


class TestRecordScan:
    """Test scan recording."""

    def test_record_scan_with_matches(self, temp_dir):
        """Test recording a scan with matches."""
        from secretsentry.score import SCORE_FILE, record_scan

        matches = [
            SecretMatch(
                rule_id="AWS_ACCESS_KEY",
                secret_type="AWS Access Key",
                severity=Severity.CRITICAL,
                line_number=1,
                line_content="test",
                matched_value="AKIAIOSFODNN7EXAMPLE",
                redacted_value="****",
                entropy=4.0,
                confidence=0.9,
                file_path="test.py",
            ),
            SecretMatch(
                rule_id="STRIPE_PUBLISHABLE",
                secret_type="Stripe Key",
                severity=Severity.MEDIUM,
                line_number=2,
                line_content="test",
                matched_value="pk_test_123",
                redacted_value="****",
                entropy=3.5,
                confidence=0.8,
                file_path="test.py",
            ),
        ]

        # Use a custom score file
        score_file = temp_dir / "history.json"

        with patch("secretsentry.score.SCORE_FILE", score_file):
            event = record_scan(matches, "/test/repo", blocked=True)

        assert event.total_secrets == 2
        assert event.critical == 1
        assert event.medium == 1
        assert event.penalty == 25 + 8  # CRITICAL + MEDIUM
        assert event.blocked is True

    def test_record_scan_empty(self, temp_dir):
        """Test recording a scan with no matches."""
        from secretsentry.score import record_scan

        score_file = temp_dir / "history.json"

        with patch("secretsentry.score.SCORE_FILE", score_file):
            event = record_scan([], "/test/repo", blocked=False)

        assert event.total_secrets == 0
        assert event.penalty == 0
        assert event.blocked is False


class TestHistoryManagement:
    """Test history file management."""

    def test_load_empty_history(self, temp_dir):
        """Test loading when no history file exists."""
        from secretsentry.score import _load_history

        score_file = temp_dir / "nonexistent.json"

        with patch("secretsentry.score.SCORE_FILE", score_file):
            history = _load_history()

        assert history == []

    def test_load_corrupted_history(self, temp_dir):
        """Test loading corrupted history file."""
        from secretsentry.score import _load_history

        score_file = temp_dir / "history.json"
        score_file.write_text("not valid json")

        with patch("secretsentry.score.SCORE_FILE", score_file):
            history = _load_history()

        assert history == []

    def test_history_limit(self, temp_dir):
        """Test history is limited to 500 events."""
        from secretsentry.score import _load_history, record_scan

        score_file = temp_dir / "history.json"

        # Create large history
        history = [
            {
                "timestamp": time.time() - i,
                "repo": "/test",
                "total_secrets": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "penalty": 0,
                "blocked": False,
            }
            for i in range(600)
        ]

        with patch("secretsentry.score.SCORE_FILE", score_file):
            score_file.parent.mkdir(parents=True, exist_ok=True)
            score_file.write_text(json.dumps(history))

            # Record one more
            record_scan([], "/test", blocked=False)

            # Should be trimmed
            loaded = _load_history()

        assert len(loaded) <= 500

    def test_clear_history_all(self, temp_dir):
        """Test clearing all history."""
        from secretsentry.score import _save_history, clear_history

        score_file = temp_dir / "history.json"

        with patch("secretsentry.score.SCORE_FILE", score_file):
            _save_history([{"test": 1}, {"test": 2}])
            count = clear_history()

        assert count == 2
        assert not score_file.exists()

    def test_clear_history_repo(self, temp_dir):
        """Test clearing history for specific repo."""
        from secretsentry.score import _load_history, _save_history, clear_history

        score_file = temp_dir / "history.json"

        history = [
            {"repo": "/repo1", "timestamp": time.time()},
            {"repo": "/repo2", "timestamp": time.time()},
            {"repo": "/repo1", "timestamp": time.time()},
        ]

        with patch("secretsentry.score.SCORE_FILE", score_file):
            _save_history(history)
            count = clear_history(repo="/repo1")
            remaining = _load_history()

        assert count == 2
        assert len(remaining) == 1
        assert remaining[0]["repo"] == "/repo2"


class TestPrintScore:
    """Test score printing."""

    def test_print_score_with_color(self, capsys):
        """Test printing score with color."""
        from secretsentry.score import print_score

        with patch("secretsentry.score._load_history", return_value=[]):
            result = print_score(use_color=True)

        captured = capsys.readouterr()

        assert "Score" in captured.out
        assert "\033[" in captured.out  # ANSI codes
        assert result.score == 100

    def test_print_score_without_color(self, capsys):
        """Test printing score without color."""
        from secretsentry.score import print_score

        with patch("secretsentry.score._load_history", return_value=[]):
            result = print_score(use_color=False)

        captured = capsys.readouterr()

        assert "Score" in captured.out
        assert "\033[" not in captured.out


class TestScoreResult:
    """Test ScoreResult dataclass."""

    def test_to_dict(self):
        """Test ScoreResult.to_dict()."""
        from secretsentry.score import ScoreResult

        result = ScoreResult(
            score=85,
            grade="B",
            scans=10,
            total_findings=5,
            penalty=15,
        )

        d = result.to_dict()

        assert d["score"] == 85
        assert d["grade"] == "B"
        assert d["scans"] == 10
        assert d["total_findings"] == 5
        assert d["penalty"] == 15


class TestSeverityPenalties:
    """Test severity penalty values."""

    def test_penalty_values(self):
        """Test penalty values are correct."""
        from secretsentry.score import SEVERITY_PENALTY

        assert SEVERITY_PENALTY[Severity.CRITICAL] == 25
        assert SEVERITY_PENALTY[Severity.HIGH] == 15
        assert SEVERITY_PENALTY[Severity.MEDIUM] == 8
        assert SEVERITY_PENALTY[Severity.LOW] == 2

    def test_penalty_ordering(self):
        """Test penalties increase with severity."""
        from secretsentry.score import SEVERITY_PENALTY

        assert SEVERITY_PENALTY[Severity.LOW] < SEVERITY_PENALTY[Severity.MEDIUM]
        assert SEVERITY_PENALTY[Severity.MEDIUM] < SEVERITY_PENALTY[Severity.HIGH]
        assert SEVERITY_PENALTY[Severity.HIGH] < SEVERITY_PENALTY[Severity.CRITICAL]
