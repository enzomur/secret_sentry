"""Tests for SecretSentry git watcher."""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from secretsentry.detector import SecretDetector


class TestGitUtilities:
    """Test git utility functions."""

    def test_check_git_available(self):
        """Test git availability check."""
        from secretsentry.watcher import check_git_available

        # Git should be available in test environment
        assert check_git_available() is True

    def test_git_root_in_repo(self, git_repo):
        """Test finding git root in repository."""
        from secretsentry.watcher import git_root

        root = git_root(git_repo)
        assert root is not None
        # Resolve to handle symlinks (e.g., /var -> /private/var on macOS)
        assert root.resolve() == git_repo.resolve()

    def test_git_root_not_in_repo(self, temp_dir):
        """Test git root outside repository."""
        from secretsentry.watcher import git_root

        root = git_root(temp_dir)
        assert root is None

    def test_ensure_git_available(self):
        """Test ensure_git_available."""
        from secretsentry.watcher import ensure_git_available

        # Should not raise
        ensure_git_available()

    def test_ensure_git_repository_valid(self, git_repo):
        """Test ensure_git_repository with valid repo."""
        from secretsentry.watcher import ensure_git_repository

        import os
        original_dir = os.getcwd()
        os.chdir(git_repo)

        try:
            root = ensure_git_repository()
            # Resolve to handle symlinks (e.g., /var -> /private/var on macOS)
            assert root.resolve() == git_repo.resolve()
        finally:
            os.chdir(original_dir)

    def test_ensure_git_repository_invalid(self, temp_dir):
        """Test ensure_git_repository outside repo."""
        from secretsentry.watcher import NotARepositoryError, ensure_git_repository

        import os
        original_dir = os.getcwd()
        os.chdir(temp_dir)

        try:
            with pytest.raises(NotARepositoryError):
                ensure_git_repository()
        finally:
            os.chdir(original_dir)


class TestStagedFiles:
    """Test staged file handling."""

    def test_staged_files_empty(self, git_repo):
        """Test getting staged files when none are staged."""
        from secretsentry.watcher import _staged_files

        files = _staged_files(git_repo)
        assert files == []

    def test_staged_files_with_files(self, git_repo):
        """Test getting staged files."""
        from secretsentry.watcher import _staged_files

        # Create and stage a file
        test_file = git_repo / "test.py"
        test_file.write_text("print('hello')")
        subprocess.run(["git", "add", "test.py"], cwd=git_repo, check=True)

        files = _staged_files(git_repo)
        assert len(files) == 1
        assert "test.py" in files[0]

    def test_staged_content(self, git_repo):
        """Test getting staged file content."""
        from secretsentry.watcher import _staged_content

        # Create and stage a file
        test_file = git_repo / "test.py"
        test_file.write_text("staged content")
        subprocess.run(["git", "add", "test.py"], cwd=git_repo, check=True)

        content = _staged_content(git_repo, "test.py")
        assert content == "staged content"

    def test_staged_content_modified_after_staging(self, git_repo):
        """Test that staged content differs from working copy."""
        from secretsentry.watcher import _staged_content

        # Create and stage a file
        test_file = git_repo / "test.py"
        test_file.write_text("staged content")
        subprocess.run(["git", "add", "test.py"], cwd=git_repo, check=True)

        # Modify working copy
        test_file.write_text("working copy content")

        # Staged content should be original
        content = _staged_content(git_repo, "test.py")
        assert content == "staged content"


class TestScanStaged:
    """Test staged file scanning."""

    def test_scan_staged_no_secrets(self, git_repo):
        """Test scanning staged files with no secrets."""
        from secretsentry.watcher import scan_staged

        # Create and stage clean file
        test_file = git_repo / "clean.py"
        test_file.write_text("print('hello')")
        subprocess.run(["git", "add", "clean.py"], cwd=git_repo, check=True)

        detector = SecretDetector()
        matches = scan_staged(detector, git_repo)
        assert matches == []

    def test_scan_staged_with_secrets(self, git_repo):
        """Test scanning staged files with secrets."""
        from secretsentry.watcher import scan_staged

        # Create and stage file with secret
        test_file = git_repo / "secrets.py"
        test_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')
        subprocess.run(["git", "add", "secrets.py"], cwd=git_repo, check=True)

        detector = SecretDetector()
        matches = scan_staged(detector, git_repo)
        assert len(matches) > 0
        assert any(m.rule_id == "AWS_ACCESS_KEY" for m in matches)


class TestPreCommitCheck:
    """Test pre-commit hook behavior."""

    def test_pre_commit_check_clean(self, git_repo, capsys):
        """Test pre-commit check with no secrets."""
        from secretsentry.watcher import pre_commit_check

        # Create and stage clean file
        test_file = git_repo / "clean.py"
        test_file.write_text("print('hello')")
        subprocess.run(["git", "add", "clean.py"], cwd=git_repo, check=True)

        result = pre_commit_check(git_repo)
        captured = capsys.readouterr()

        assert result == 0
        assert "No secrets" in captured.out

    def test_pre_commit_check_with_secrets(self, git_repo, capsys):
        """Test pre-commit check with secrets."""
        from secretsentry.watcher import pre_commit_check

        # Create and stage file with secret
        test_file = git_repo / "secrets.py"
        test_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')
        subprocess.run(["git", "add", "secrets.py"], cwd=git_repo, check=True)

        result = pre_commit_check(git_repo)
        captured = capsys.readouterr()

        assert result == 1
        assert "BLOCKED" in captured.out


class TestHookInstallation:
    """Test hook installation and removal."""

    def test_install_hook(self, git_repo):
        """Test installing pre-commit hook."""
        from secretsentry.watcher import install_hook

        hook_path = install_hook(git_repo)

        assert hook_path.exists()
        content = hook_path.read_text()
        assert "secretsentry" in content
        assert hook_path.stat().st_mode & 0o111  # Executable

    def test_install_hook_idempotent(self, git_repo):
        """Test installing hook twice is idempotent."""
        from secretsentry.watcher import install_hook

        install_hook(git_repo)
        install_hook(git_repo)

        hook_path = git_repo / ".git" / "hooks" / "pre-commit"
        content = hook_path.read_text()

        # Should only have one secretsentry entry
        assert content.count("secretsentry pre-commit") == 1

    def test_install_hook_with_existing(self, git_repo):
        """Test installing hook when another hook exists."""
        from secretsentry.watcher import install_hook

        # Create existing hook
        hook_dir = git_repo / ".git" / "hooks"
        hook_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hook_dir / "pre-commit"
        hook_path.write_text("#!/bin/sh\necho 'existing hook'\n")
        hook_path.chmod(0o755)

        install_hook(git_repo)

        content = hook_path.read_text()
        assert "existing hook" in content
        assert "secretsentry" in content

    def test_uninstall_hook(self, git_repo):
        """Test removing pre-commit hook."""
        from secretsentry.watcher import install_hook, uninstall_hook

        install_hook(git_repo)
        result = uninstall_hook(git_repo)

        assert result is True
        hook_path = git_repo / ".git" / "hooks" / "pre-commit"
        assert not hook_path.exists()

    def test_uninstall_hook_not_found(self, git_repo):
        """Test uninstalling when no hook exists."""
        from secretsentry.watcher import uninstall_hook

        result = uninstall_hook(git_repo)
        assert result is False

    def test_uninstall_hook_preserves_other(self, git_repo):
        """Test uninstalling preserves other hook content."""
        from secretsentry.watcher import install_hook, uninstall_hook

        # Create hook with other content first
        hook_dir = git_repo / ".git" / "hooks"
        hook_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hook_dir / "pre-commit"
        hook_path.write_text("#!/bin/sh\necho 'other hook'\nrun_tests.sh\n")
        hook_path.chmod(0o755)

        # Add our hook
        install_hook(git_repo)

        # Remove our hook
        uninstall_hook(git_repo)

        # Other content should remain
        assert hook_path.exists()
        content = hook_path.read_text()
        assert "other hook" in content
        assert "secretsentry" not in content


class TestPrinting:
    """Test output printing functions."""

    def test_print_banner_with_color(self, capsys):
        """Test banner printing with color."""
        from secretsentry.watcher import print_banner

        print_banner(use_color=True)
        captured = capsys.readouterr()

        assert "SecretSentry" in captured.out
        assert "\033[" in captured.out  # ANSI codes

    def test_print_banner_without_color(self, capsys):
        """Test banner printing without color."""
        from secretsentry.watcher import print_banner

        print_banner(use_color=False)
        captured = capsys.readouterr()

        assert "SecretSentry" in captured.out
        assert "\033[" not in captured.out  # No ANSI codes

    def test_print_match_with_color(self, capsys, detector):
        """Test match printing with color."""
        from secretsentry.watcher import print_match

        content = 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")

        print_match(matches[0], use_color=True)
        captured = capsys.readouterr()

        assert "CRITICAL" in captured.out or "AWS" in captured.out
        assert "\033[" in captured.out

    def test_print_match_without_color(self, capsys, detector):
        """Test match printing without color."""
        from secretsentry.watcher import print_match

        content = 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")

        print_match(matches[0], use_color=False)
        captured = capsys.readouterr()

        assert "CRITICAL" in captured.out or "AWS" in captured.out
        assert "\033[" not in captured.out


class TestWatchMode:
    """Test watch mode (limited testing due to infinite loop)."""

    def test_watch_mode_integration(self, git_repo):
        """Test watch mode can be started and interrupted."""
        from threading import Thread
        import time

        from secretsentry.watcher import watch_mode
        from secretsentry.config import Config

        config = Config(color=False)
        exception_raised = []

        def run_watch():
            try:
                watch_mode(git_repo, interval=0.1, config=config)
            except KeyboardInterrupt:
                pass
            except Exception as e:
                exception_raised.append(e)

        thread = Thread(target=run_watch, daemon=True)
        thread.start()

        # Let it run briefly
        time.sleep(0.3)

        # Thread will be killed when test ends (daemon=True)
        # Just verify no exceptions were raised
        assert len(exception_raised) == 0


class TestErrorHandling:
    """Test error handling."""

    def test_git_not_found_error(self):
        """Test GitNotFoundError."""
        from secretsentry.watcher import GitNotFoundError

        error = GitNotFoundError("Git not found")
        assert "Git not found" in str(error)

    def test_not_a_repository_error(self):
        """Test NotARepositoryError."""
        from secretsentry.watcher import NotARepositoryError

        error = NotARepositoryError("Not in repo")
        assert "Not in repo" in str(error)

    @patch("secretsentry.watcher.shutil.which")
    def test_ensure_git_available_not_found(self, mock_which):
        """Test ensure_git_available when git is not installed."""
        from secretsentry.watcher import GitNotFoundError, ensure_git_available

        mock_which.return_value = None

        with pytest.raises(GitNotFoundError):
            ensure_git_available()
