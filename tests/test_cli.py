"""Tests for SecretSentry CLI."""

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


class TestCLICommands:
    """Test CLI command functions."""

    def test_cmd_version(self, capsys):
        """Test version command."""
        from secretsentry.cli import cmd_version

        class Args:
            pass

        result = cmd_version(Args())
        captured = capsys.readouterr()

        assert result == 0
        assert "SecretSentry" in captured.out
        assert "Python" in captured.out

    def test_cmd_scan_no_secrets(self, temp_dir, capsys):
        """Test scan command with no secrets."""
        from secretsentry.cli import cmd_scan

        # Create a clean file
        clean_file = temp_dir / "clean.py"
        clean_file.write_text('print("Hello, World!")')

        class Args:
            path = str(temp_dir)
            format = None
            min_severity = None
            no_color = True
            config = None
            export = None
            quiet = False
            verbose = False

        result = cmd_scan(Args())
        captured = capsys.readouterr()

        assert result == 0
        assert "No secrets found" in captured.out

    def test_cmd_scan_with_secrets(self, temp_dir, capsys):
        """Test scan command with secrets."""
        from secretsentry.cli import cmd_scan

        # Create a file with secrets
        secret_file = temp_dir / "secrets.py"
        secret_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')

        class Args:
            path = str(temp_dir)
            format = None
            min_severity = None
            no_color = True
            config = None
            export = None
            quiet = False
            verbose = False

        result = cmd_scan(Args())
        captured = capsys.readouterr()

        assert result == 1
        assert "secret(s) found" in captured.out

    def test_cmd_scan_json_output(self, temp_dir, capsys):
        """Test scan command with JSON output."""
        from secretsentry.cli import cmd_scan

        secret_file = temp_dir / "secrets.py"
        secret_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')

        class Args:
            path = str(temp_dir)
            format = "json"
            min_severity = None
            no_color = False
            config = None
            export = None
            quiet = False
            verbose = False

        result = cmd_scan(Args())
        captured = capsys.readouterr()

        output = json.loads(captured.out)
        assert "version" in output
        assert "findings" in output
        assert "summary" in output

    def test_cmd_scan_csv_output(self, temp_dir, capsys):
        """Test scan command with CSV output."""
        from secretsentry.cli import cmd_scan

        secret_file = temp_dir / "secrets.py"
        secret_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')

        class Args:
            path = str(temp_dir)
            format = "csv"
            min_severity = None
            no_color = False
            config = None
            export = None
            quiet = False
            verbose = False

        result = cmd_scan(Args())
        captured = capsys.readouterr()

        lines = captured.out.strip().split("\n")
        assert "rule_id" in lines[0]  # Header
        assert len(lines) >= 2  # Header + at least one row

    def test_cmd_scan_export(self, temp_dir, capsys):
        """Test scan command with export."""
        from secretsentry.cli import cmd_scan

        secret_file = temp_dir / "secrets.py"
        secret_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')
        export_file = temp_dir / "results.json"

        class Args:
            path = str(temp_dir)
            format = "json"
            min_severity = None
            no_color = True
            config = None
            export = str(export_file)
            quiet = False
            verbose = False

        result = cmd_scan(Args())

        assert export_file.exists()
        content = json.loads(export_file.read_text())
        assert "findings" in content

    def test_cmd_scan_min_severity(self, temp_dir, capsys):
        """Test scan command with min severity filter."""
        from secretsentry.cli import cmd_scan

        # Create file with different severity secrets
        secret_file = temp_dir / "secrets.py"
        secret_file.write_text('''
# CRITICAL
API_KEY = "AKIAIOSFODNN7EXAMPLE"
# MEDIUM
STRIPE_PK = "pk_live_51H2LkKJHGFDSAhjk12345678901234"
''')

        class Args:
            path = str(temp_dir)
            format = "json"
            min_severity = "critical"
            no_color = False
            config = None
            export = None
            quiet = False
            verbose = False

        result = cmd_scan(Args())
        captured = capsys.readouterr()

        output = json.loads(captured.out)
        # Should only have CRITICAL findings
        for finding in output["findings"]:
            assert finding["severity"] == "CRITICAL"

    def test_cmd_scan_nonexistent_path(self, capsys):
        """Test scan command with nonexistent path."""
        from secretsentry.cli import cmd_scan

        class Args:
            path = "/nonexistent/path"
            format = None
            min_severity = None
            no_color = True
            config = None
            export = None
            quiet = False
            verbose = False

        result = cmd_scan(Args())
        captured = capsys.readouterr()

        assert result == 1
        assert "not found" in captured.err.lower()

    def test_cmd_init(self, temp_dir, monkeypatch):
        """Test init command."""
        from secretsentry.cli import cmd_init

        monkeypatch.chdir(temp_dir)

        class Args:
            force = False

        result = cmd_init(Args())

        config_file = temp_dir / ".secretsentry.yaml"
        assert result == 0
        assert config_file.exists()

    def test_cmd_init_existing_file(self, temp_dir, monkeypatch, capsys):
        """Test init command with existing config."""
        from secretsentry.cli import cmd_init

        monkeypatch.chdir(temp_dir)

        # Create existing config
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("existing: true")

        class Args:
            force = False

        result = cmd_init(Args())
        captured = capsys.readouterr()

        assert result == 1
        assert "already exists" in captured.err

    def test_cmd_init_force(self, temp_dir, monkeypatch):
        """Test init command with force flag."""
        from secretsentry.cli import cmd_init

        monkeypatch.chdir(temp_dir)

        # Create existing config
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("existing: true")

        class Args:
            force = True

        result = cmd_init(Args())

        assert result == 0
        content = config_file.read_text()
        assert "existing" not in content


class TestCLIGitCommands:
    """Test CLI commands that require git."""

    def test_cmd_install_hook(self, git_repo, capsys):
        """Test install-hook command."""
        from secretsentry.cli import cmd_install_hook

        # Change to git repo
        import os
        original_dir = os.getcwd()
        os.chdir(git_repo)

        try:
            class Args:
                config = None

            result = cmd_install_hook(Args())
            captured = capsys.readouterr()

            assert result == 0
            assert "installed" in captured.out.lower()

            hook_path = git_repo / ".git" / "hooks" / "pre-commit"
            assert hook_path.exists()
            assert "secretsentry" in hook_path.read_text()
        finally:
            os.chdir(original_dir)

    def test_cmd_uninstall_hook(self, git_repo, capsys):
        """Test uninstall-hook command."""
        from secretsentry.cli import cmd_install_hook, cmd_uninstall_hook

        import os
        original_dir = os.getcwd()
        os.chdir(git_repo)

        try:
            class Args:
                config = None

            # Install first
            cmd_install_hook(Args())

            # Then uninstall
            result = cmd_uninstall_hook(Args())
            captured = capsys.readouterr()

            assert result == 0
            assert "removed" in captured.out.lower()
        finally:
            os.chdir(original_dir)

    def test_cmd_watch_not_git_repo(self, temp_dir, capsys, monkeypatch):
        """Test watch command outside git repo."""
        from secretsentry.cli import cmd_watch

        monkeypatch.chdir(temp_dir)

        class Args:
            interval = 1.0
            no_color = True
            config = None

        result = cmd_watch(Args())
        captured = capsys.readouterr()

        assert result == 1
        assert "not" in captured.err.lower() and "git" in captured.err.lower()

    def test_cmd_score(self, capsys):
        """Test score command."""
        from secretsentry.cli import cmd_score

        class Args:
            format = None
            no_color = True
            config = None

        result = cmd_score(Args())
        captured = capsys.readouterr()

        assert result == 0
        assert "Score" in captured.out or "score" in captured.out

    def test_cmd_score_json(self, capsys):
        """Test score command with JSON output."""
        from secretsentry.cli import cmd_score

        class Args:
            format = "json"
            no_color = False
            config = None

        result = cmd_score(Args())
        captured = capsys.readouterr()

        output = json.loads(captured.out)
        assert "score" in output
        assert "grade" in output


class TestCLIConfigLoading:
    """Test CLI configuration loading."""

    def test_config_from_file(self, temp_dir, monkeypatch):
        """Test loading config from file."""
        from secretsentry.cli import _get_config

        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("""
min_severity: HIGH
output:
  format: json
  color: false
""")

        class Args:
            config = str(config_file)
            format = None
            min_severity = None
            no_color = False

        config = _get_config(Args())
        assert config.min_severity == "HIGH"

    def test_cli_flags_override_config(self, temp_dir):
        """Test that CLI flags override config file."""
        from secretsentry.cli import _get_config

        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("""
min_severity: LOW
output:
  format: text
""")

        class Args:
            config = str(config_file)
            format = "json"
            min_severity = "CRITICAL"
            no_color = True

        config = _get_config(Args())
        assert config.min_severity == "CRITICAL"
        assert config.output_format.value == "json"
        assert config.color is False


class TestCLIHelpers:
    """Test CLI helper functions."""

    def test_format_json_output(self):
        """Test JSON output formatting."""
        from secretsentry.cli import _format_json_output
        from secretsentry.detector import SecretMatch, Severity

        matches = [
            SecretMatch(
                rule_id="TEST",
                secret_type="Test",
                severity=Severity.HIGH,
                line_number=1,
                line_content="test",
                matched_value="secret",
                redacted_value="****",
                entropy=4.0,
                confidence=0.9,
                file_path="test.py",
            )
        ]

        output = _format_json_output(matches, files_scanned=10)
        data = json.loads(output)

        assert data["version"]
        assert data["files_scanned"] == 10
        assert len(data["findings"]) == 1
        assert "summary" in data

    def test_format_csv_output(self):
        """Test CSV output formatting."""
        from secretsentry.cli import _format_csv_output
        from secretsentry.detector import SecretMatch, Severity

        matches = [
            SecretMatch(
                rule_id="TEST",
                secret_type="Test",
                severity=Severity.HIGH,
                line_number=1,
                line_content="test",
                matched_value="secret",
                redacted_value="****",
                entropy=4.0,
                confidence=0.9,
                file_path="test.py",
            )
        ]

        output = _format_csv_output(matches)
        lines = output.strip().split("\n")

        assert len(lines) == 2
        assert "rule_id" in lines[0]
        assert "TEST" in lines[1]


class TestCLIIntegration:
    """Integration tests using subprocess."""

    def test_help_command(self):
        """Test --help flag."""
        result = subprocess.run(
            [sys.executable, "-m", "secretsentry", "--help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "secretsentry" in result.stdout.lower()

    def test_version_flag(self):
        """Test --version flag."""
        result = subprocess.run(
            [sys.executable, "-m", "secretsentry", "--version"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "SecretSentry" in result.stdout

    def test_scan_help(self):
        """Test scan --help."""
        result = subprocess.run(
            [sys.executable, "-m", "secretsentry", "scan", "--help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        assert "--format" in result.stdout
